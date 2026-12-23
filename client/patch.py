#!/usr/bin/env python3
"""Table-driven, assertion-checked binary patcher for Arc.app (macOS).

Redirects Firebase Auth endpoints to a self-hosted / local Firebase Auth
Emulator, downgrades Keychain APIs for re-signing without restricted
entitlements, bypasses the post-2026-12-22 EOL lockout screen, and fixes the
CloudKit Preferences crash.
"""

from __future__ import annotations

import argparse
import json
import os
import plistlib
import shlex
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

ALL_GROUPS = ("endpoints", "keychain", "eol_bypass", "cloudkit_fix")
CLIENT_DIR = Path(__file__).resolve().parent
REPO_ROOT = CLIENT_DIR.parent


def _parse_yaml_scalar(raw: str) -> str:
    val = raw.strip()
    if not val:
        return ""
    if val[0] in ("'", '"'):
        quote = val[0]
        out: list[str] = []
        escaped = False
        for ch in val[1:]:
            if quote == '"' and escaped:
                out.append(ch)
                escaped = False
                continue
            if quote == '"' and ch == "\\":
                escaped = True
                continue
            if ch == quote:
                return "".join(out)
            out.append(ch)
        return "".join(out)
    # Unquoted scalar: strip trailing inline comment (` #...`)
    if " #" in val:
        val = val.split(" #", 1)[0].rstrip()
    if val in ("null", "~"):
        return ""
    return val


def load_config_yaml(cfg_path: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    if not cfg_path.is_file():
        return values
    for raw_line in cfg_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or ":" not in line:
            continue
        key, raw_val = line.split(":", 1)
        key = key.strip().lower()
        val = _parse_yaml_scalar(raw_val)
        if key in ("arc_app", "arc_backup") and val:
            val = os.path.expanduser(os.path.expandvars(val))
        values[key] = val
    return values


def dump_config_shell(cfg_path: Path) -> int:
    if not cfg_path.is_file():
        raise SystemExit(f"ERROR: Config file not found: {cfg_path}")
    cfg = load_config_yaml(cfg_path)
    mapping = {
        "AUTH_URL": cfg.get("auth_url", "http://127.0.0.1:9099"),
        "EMAIL": cfg.get("email", ""),
        "PASSWORD": cfg.get("password", ""),
        "DISPLAY_NAME": cfg.get("display_name", ""),
        "ARC_APP": cfg.get("arc_app") or "/Applications/Arc.app",
        "ARC_BACKUP": cfg.get("arc_backup") or os.path.expanduser("~/Desktop/Arc.app.backup"),
        "SIGN_IDENTITY": cfg.get("sign_identity", ""),
    }
    for k, v in mapping.items():
        print(f"{k}={shlex.quote(v)}")
    return 0


def parse_auth_url(auth_url: str) -> tuple[str, str]:
    parsed = urlparse(auth_url.strip())
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise SystemExit(
            f"ERROR: Invalid AUTH_URL {auth_url!r}; expected http://host[:port] or https://host[:port]"
        )
    if parsed.path not in ("", "/") or parsed.query or parsed.fragment:
        raise SystemExit(
            f"ERROR: AUTH_URL must not contain a path/query, got: {auth_url!r}"
        )
    return parsed.scheme, parsed.netloc


def parse_hex_int(value: str | int) -> int:
    if isinstance(value, int):
        return value
    return int(value, 0)


def read_bundle_info(app_path: Path) -> tuple[str, str]:
    plist_path = app_path / "Contents" / "Info.plist"
    if not plist_path.is_file():
        raise SystemExit(f"ERROR: Info.plist not found at {plist_path}")
    with plist_path.open("rb") as f:
        info = plistlib.load(f)
    return (
        str(info.get("CFBundleIdentifier", "")),
        str(info.get("CFBundleShortVersionString", "")),
    )


def validate_hostport(hostport: str, max_len: int) -> bytes:
    if not hostport:
        raise SystemExit("ERROR: --hostport cannot be empty")
    if "://" in hostport or "/" in hostport or any(c.isspace() for c in hostport):
        raise SystemExit(
            f"ERROR: --hostport must be 'host' or 'host:port' without scheme/path, got: {hostport!r}"
        )
    try:
        raw = hostport.encode("ascii")
    except UnicodeEncodeError as exc:
        raise SystemExit(f"ERROR: --hostport must be ASCII: {exc}") from exc
    if len(raw) > max_len:
        raise SystemExit(
            f"ERROR: --hostport {hostport!r} is {len(raw)} bytes, exceeds binary slot limit {max_len}"
        )
    return raw


def check_fat_slice(data: bytes | bytearray, expected_cputype: int, expected_off: int) -> None:
    if len(data) < 28:
        raise SystemExit("ERROR: Binary is too small to be a Mach-O fat binary")
    magic, nfat = struct.unpack(">II", data[:8])
    if magic != 0xCAFEBABE:
        raise SystemExit(f"ERROR: Expected fat Mach-O magic 0xcafebabe, got 0x{magic:08x}")
    found = []
    for i in range(nfat):
        cputype, _cpusub, offset, _size, _align = struct.unpack(
            ">IIIII", data[8 + i * 20 : 8 + (i + 1) * 20]
        )
        found.append((cputype, offset))
        if cputype == expected_cputype and offset == expected_off:
            return
    formatted = ", ".join(f"(cputype=0x{c:x}, off=0x{o:x})" for c, o in found)
    raise SystemExit(
        f"ERROR: Expected slice (cputype=0x{expected_cputype:x}, off=0x{expected_off:x}) "
        f"not found. Found: {formatted}"
    )


def pad_cstring(payload: bytes, slot_len: int, entry_id: str) -> bytes:
    if len(payload) > slot_len:
        raise SystemExit(
            f"ERROR: [{entry_id}] payload {payload!r} ({len(payload)} bytes) exceeds slot_len {slot_len}"
        )
    return payload + b"\x00" * (slot_len - len(payload))


def resolve_patch_bytes(
    entry: dict[str, Any], scheme: str, hostport: bytes
) -> tuple[int, bytes, bytes, bool]:
    """Return (offset, orig_bytes, target_bytes, is_active)."""
    entry_id = entry["id"]
    off = parse_hex_int(entry["off"])
    kind = entry["kind"]
    when = entry.get("when")
    is_active = True
    if when == "scheme==http":
        is_active = scheme == "http"
    elif when == "scheme==https":
        is_active = scheme == "https"
    elif when is not None:
        raise SystemExit(f"ERROR: Unsupported condition {when!r} in {entry_id}")

    if kind == "cstring_scheme":
        slot_len = int(entry["slot_len"])
        orig = pad_cstring(entry["orig_ascii"].encode("ascii"), slot_len, entry_id)
        target = pad_cstring(f"{scheme}:".encode("ascii"), slot_len, entry_id)
        return off, orig, target, is_active

    if kind == "cstring_host":
        slot_len = int(entry["slot_len"])
        orig = bytes.fromhex(entry["orig_hex"])
        assert len(orig) == slot_len, f"[{entry_id}] orig_hex length != slot_len"
        if len(hostport) + 1 > slot_len:
            raise SystemExit(
                f"ERROR: [{entry_id}] hostport + NUL ({len(hostport) + 1}) > slot_len {slot_len}"
            )
        target = pad_cstring(hostport, slot_len, entry_id)
        return off, orig, target, is_active

    if kind == "cstring_token_template":
        slot_len = int(entry["slot_len"])
        orig = pad_cstring(entry["orig_ascii"].encode("ascii"), slot_len, entry_id)
        tmpl = f"{scheme}://%@/v1/token?key=%@".encode("ascii")
        target = pad_cstring(tmpl, slot_len, entry_id)
        return off, orig, target, is_active

    if kind == "cstring_fixed":
        slot_len = int(entry["slot_len"])
        orig = entry["orig_ascii"].encode("ascii")
        target = entry["new_ascii"].encode("ascii")
        assert len(orig) == slot_len and len(target) == slot_len
        return off, orig, target, is_active

    if kind == "cstring_assert":
        orig = bytes.fromhex(entry["orig_hex"])
        return off, orig, orig, is_active

    if kind == "u64_len_scheme":
        orig = struct.pack("<Q", int(entry["orig_u64"]))
        target = struct.pack("<Q", len(scheme) + 1)
        return off, orig, target, is_active

    if kind == "u64_len_host":
        orig = struct.pack("<Q", int(entry["orig_u64"]))
        target = struct.pack("<Q", len(hostport))
        return off, orig, target, is_active

    if kind == "u64_len_token_template":
        orig = struct.pack("<Q", int(entry["orig_u64"]))
        tmpl_len = len(f"{scheme}://%@/v1/token?key=%@")
        target = struct.pack("<Q", tmpl_len)
        return off, orig, target, is_active

    if kind == "u64_assert":
        orig = struct.pack("<Q", int(entry["orig_u64"]))
        return off, orig, orig, is_active

    if kind == "bytes":
        orig = bytes.fromhex(entry["orig_hex"])
        new = bytes.fromhex(entry["new_hex"])
        assert len(orig) == len(new), f"[{entry_id}] orig_hex/new_hex length mismatch"
        target = new if is_active else orig
        return off, orig, target, True

    raise SystemExit(f"ERROR: Unknown patch kind {kind!r} in {entry_id}")


def run_dyld_fixups_check(bin_path: Path, arch: str) -> None:
    cmd = ["dyld_info", "-arch", arch, "-fixups", str(bin_path)]
    proc = subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
    if proc.returncode != 0:
        raise SystemExit(
            f"ERROR: {' '.join(cmd)} failed (rc={proc.returncode}): {proc.stderr.strip()}"
        )


def run_codesign_verify(app_path: Path) -> None:
    proc = subprocess.run(
        ["codesign", "-vv", str(app_path)],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    if proc.returncode != 0:
        raise SystemExit(
            f"ERROR: codesign -vv failed (rc={proc.returncode}). Run ./client/sign.sh first:\n{proc.stdout.strip()}"
        )


def atomic_write(path: Path, data: bytes | bytearray) -> None:
    mode = stat.S_IMODE(path.stat().st_mode)
    fd, tmp_name = tempfile.mkstemp(prefix=".Arc.patch.", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp_path, mode)
        os.replace(tmp_path, path)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise


def load_table(table_arg: str | None, version: str) -> dict[str, Any]:
    if table_arg:
        table_path = Path(table_arg)
    else:
        table_path = CLIENT_DIR / f"{version}.json"
    if not table_path.is_file():
        raise SystemExit(
            f"ERROR: No patch table for Arc version {version!r} at {table_path}.\n"
            f"Pass --table <path> if you have a custom table."
        )
    with table_path.open("r", encoding="utf-8") as f:
        return json.load(f)


def parse_args(argv: list[str]) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description="Table-driven assertion-checked binary patcher for Arc.app"
    )
    p.add_argument(
        "--config",
        default=None,
        help="Path to config.yaml file (default: auto-load ./config.yaml if present)",
    )
    p.add_argument(
        "--dump-config",
        default=None,
        help=argparse.SUPPRESS,
    )
    p.add_argument(
        "--app",
        default=None,
        help="Path to target Arc.app bundle (default: arc_app in config.yaml or /Applications/Arc.app)",
    )
    p.add_argument(
        "--binary",
        default=None,
        help="Optional direct path to Arc Mach-O binary (overrides --app/Contents/MacOS/Arc)",
    )
    p.add_argument(
        "--table",
        default=None,
        help="Path to patch table JSON (default: auto-detect client/<version>.json)",
    )
    p.add_argument(
        "--auth-url",
        default=None,
        help="Auth service URL, e.g. http://127.0.0.1:9099 or https://arc.example.com (default: auth_url in config.yaml)",
    )
    p.add_argument(
        "--scheme",
        choices=("http", "https"),
        default=None,
        help="Auth service scheme (overrides --auth-url / config.yaml)",
    )
    p.add_argument(
        "--hostport",
        default=None,
        help="Auth service host[:port], max 19 ASCII chars (overrides --auth-url / config.yaml)",
    )
    p.add_argument(
        "--slice",
        default="arm64",
        help="Mach-O architecture slice to patch (default: arm64)",
    )
    p.add_argument(
        "--groups",
        default=",".join(ALL_GROUPS),
        help=f"Comma-separated patch groups (default: {','.join(ALL_GROUPS)})",
    )
    p.add_argument(
        "--backup",
        default=None,
        help="Create a clean backup of --app at this path before patching (if not already present)",
    )
    p.add_argument(
        "--from-backup",
        default=None,
        help="Read original Mach-O binary from this clean Arc.app backup before applying patches (auto-uses arc_backup from config.yaml if it exists)",
    )
    p.add_argument(
        "--dry-run",
        action="store_true",
        help="Validate assertions and print planned changes without writing",
    )
    p.add_argument(
        "--verify",
        action="store_true",
        help="Verify target binary already matches all expected patched bytes + dyld_info fixups",
    )
    p.add_argument(
        "--verify-codesign",
        action="store_true",
        help="With --verify, also run `codesign -vv` on --app",
    )
    return p.parse_args(argv)


def main(argv: list[str]) -> int:
    args = parse_args(argv)
    if args.dump_config:
        return dump_config_shell(Path(args.dump_config).expanduser())

    cfg_path = Path(args.config).expanduser() if args.config else REPO_ROOT / "config.yaml"
    if args.config and not cfg_path.is_file():
        raise SystemExit(f"ERROR: --config file not found: {cfg_path}")
    cfg = load_config_yaml(cfg_path)

    auth_url = args.auth_url or cfg.get("auth_url")
    cfg_scheme, cfg_hostport = (
        parse_auth_url(auth_url) if auth_url else ("http", "127.0.0.1:9099")
    )
    args.scheme = args.scheme or cfg_scheme
    args.hostport = args.hostport or cfg_hostport
    args.app = args.app or cfg.get("arc_app") or "/Applications/Arc.app"

    if not args.verify and not args.binary and not args.from_backup:
        cfg_backup = cfg.get("arc_backup")
        if cfg_backup and Path(cfg_backup).expanduser().exists():
            args.from_backup = cfg_backup

    app_path = Path(args.app).expanduser()
    bin_path = Path(args.binary).expanduser() if args.binary else app_path / "Contents" / "MacOS" / "Arc"

    if args.binary and not args.table:
        raise SystemExit("ERROR: --table is required when using --binary without --app")

    if not args.binary:
        bundle_id, version = read_bundle_info(app_path)
    else:
        bundle_id, version = "company.thebrowser.Browser", "custom"

    table = load_table(args.table, version)
    expected_bid = table.get("bundle_identifier")
    if expected_bid and bundle_id and bundle_id != expected_bid:
        raise SystemExit(f"ERROR: Bundle ID mismatch: expected {expected_bid}, got {bundle_id}")
    expected_ver = table.get("bundle_short_version")
    if not args.binary and expected_ver and version != expected_ver:
        raise SystemExit(
            f"ERROR: Arc version mismatch: table is for {expected_ver}, app is {version}"
        )

    slices = table.get("slices", {})
    if args.slice not in slices:
        supported = ", ".join(sorted(slices.keys()))
        raise SystemExit(
            f"ERROR: Slice {args.slice!r} is not supported by this table (supported: {supported}). "
            f"Note: x86_64 uses distinct offsets/instructions and cannot be derived by a constant delta."
        )

    slice_cfg = slices[args.slice]
    max_hostport_len = int(slice_cfg.get("max_hostport_len", 19))
    hostport_bytes = validate_hostport(args.hostport, max_hostport_len)

    selected_groups = [g.strip() for g in args.groups.split(",") if g.strip()]
    unknown_groups = set(selected_groups) - set(ALL_GROUPS)
    if unknown_groups:
        raise SystemExit(f"ERROR: Unknown group(s): {', '.join(sorted(unknown_groups))}")

    if args.from_backup:
        src_backup = Path(args.from_backup).expanduser()
        source_bin = (
            src_backup / "Contents" / "MacOS" / "Arc"
            if src_backup.is_dir()
            else src_backup
        )
        if not source_bin.is_file():
            raise SystemExit(f"ERROR: --from-backup binary not found: {source_bin}")
    else:
        source_bin = bin_path

    if not source_bin.is_file():
        raise SystemExit(f"ERROR: Target binary not found: {source_bin}")

    if not args.verify and not args.dry_run and args.backup:
        backup_path = Path(args.backup).expanduser()
        if not backup_path.exists():
            if args.binary:
                shutil.copy2(bin_path, backup_path)
            else:
                shutil.copytree(app_path, backup_path, symlinks=True)
            print(f"[backup] Created clean backup at {backup_path}")
        else:
            print(f"[backup] Using existing backup at {backup_path}")

    data = bytearray(source_bin.read_bytes())
    check_fat_slice(
        data,
        parse_hex_int(slice_cfg["cputype"]),
        parse_hex_int(slice_cfg["fat_offset"]),
    )

    applied = 0
    already = 0
    unchanged = 0
    mismatches: list[str] = []

    for entry in slice_cfg["patches"]:
        if entry["group"] not in selected_groups:
            continue
        off, orig_b, target_b, _is_active = resolve_patch_bytes(
            entry, args.scheme, hostport_bytes
        )
        if off + len(orig_b) > len(data):
            mismatches.append(f"[{entry['id']}] offset 0x{off:x} out of bounds")
            continue
        cur_b = bytes(data[off : off + len(orig_b)])

        if args.verify:
            if cur_b != target_b:
                mismatches.append(
                    f"[{entry['id']}] @0x{off:x}: got {cur_b.hex()}, expected {target_b.hex()}"
                )
            else:
                already += 1
            continue

        if cur_b == target_b:
            if orig_b == target_b:
                unchanged += 1
            else:
                already += 1
                print(f"  [skip]  {entry['id']:38s} @0x{off:x} (already patched)")
            continue

        if cur_b == orig_b:
            data[off : off + len(target_b)] = target_b
            applied += 1
            print(f"  [patch] {entry['id']:38s} @0x{off:x} ({entry['desc']})")
            continue

        mismatches.append(
            f"[{entry['id']}] @0x{off:x}: unexpected bytes {cur_b.hex()} "
            f"(expected orig {orig_b.hex()} or target {target_b.hex()})"
        )

    if mismatches:
        print("ERROR: Assertion check failed (no files were modified):", file=sys.stderr)
        for m in mismatches:
            print(f"  - {m}", file=sys.stderr)
        if not args.from_backup and not args.verify:
            print(
                "HINT: If this binary was previously patched for another --hostport/--scheme, "
                "re-run with --from-backup <clean Arc.app backup>.",
                file=sys.stderr,
            )
        return 1

    if args.verify:
        run_dyld_fixups_check(source_bin, args.slice)
        if args.verify_codesign and not args.binary:
            run_codesign_verify(app_path)
        print(
            f"VERIFY OK: {already} entries match {args.scheme}://{args.hostport} "
            f"(slice={args.slice}, dyld_info fixups=0)"
        )
        return 0

    if args.dry_run:
        print(
            f"DRY-RUN OK: would apply {applied}, skip {already} already-patched, "
            f"{unchanged} sanity/unchanged for {args.scheme}://{args.hostport}"
        )
        return 0

    if applied > 0 or args.from_backup:
        atomic_write(bin_path, data)
        run_dyld_fixups_check(bin_path, args.slice)
        print(
            f"PATCH OK: applied={applied}, skipped={already}, unchanged={unchanged} "
            f"-> {bin_path} ({args.scheme}://{args.hostport}, dyld_info fixups=0)"
        )
        print("NEXT: Re-sign the bundle with ./client/sign.sh before launching Arc.")
    else:
        run_dyld_fixups_check(bin_path, args.slice)
        print(
            f"NO-OP: binary already matches {args.scheme}://{args.hostport} "
            f"(skipped={already}, unchanged={unchanged}, dyld_info fixups=0)"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
