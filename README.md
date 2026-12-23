# Arc Revive

English | [简体中文](README.zh-CN.md)

Keep using **Arc Browser on macOS** after shutdown — bypass the `Thank you for using Arc` lockout screen by signing in with a local or self-hosted auth server.

> Currently supports **Apple Silicon (`arm64`) / Arc `1.178.2`** (see [`client/1.178.2.json`](client/1.178.2.json)).

---

## Quick Start

### 1. Configure `config.yaml`

```bash
cp config.yaml.example config.yaml
```

Edit `config.yaml`:

```yaml
auth_url: http://127.0.0.1:9099   # Local Docker, or self-hosted HTTPS e.g. https://<arc.example.com> (host[:port] <= 19 chars)
email: <example@example.com>      # Login email
password: ""                      # Leave empty to auto-generate and print a 32-char hex password
display_name: <example>           # Display nickname
sign_identity: ""                 # Leave empty for ad-hoc signing, or set "<Apple Development: ...>"
```

### 2. Start the Auth Emulator & Create Account

```bash
./setup-server.sh
```

### 3. Patch & Re-sign Local `Arc.app`

```bash
# Quit Arc -> back up to ~/Desktop/Arc.app.backup -> patch -> re-sign -> verify -> launch Arc
./setup-client.sh
```

### 4. Sign In

Sign in on the Arc login screen using the email and password from `config.yaml`.

---

## What It Patches

- **Auth Redirect**: Redirects Firebase sign-in and token refresh endpoints to your self-hosted service.
- **Keychain Compatibility**: Uses the default login keychain for auth tokens so re-signed builds work without official entitlements.
- **EOL Lockout Bypass**: Disables the farewell banner and force sign-out flag, and changes the built-in shutdown year to `9999`.
- **Settings Crash Fix**: Skips CloudKit initialization to prevent Settings from crashing after re-signing.

---

## Disclaimer

For personal local data preservation and research only. This repository does not distribute any Arc binaries or proprietary assets.

## License

[MIT](LICENSE)
