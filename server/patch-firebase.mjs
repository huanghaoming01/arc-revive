#!/usr/bin/env node
/**
 * Build-time assertion patcher for firebase-tools@16.0.1 Auth Emulator.
 *
 * Patches two files under the global firebase-tools installation:
 *  1. lib/emulator/auth/server.js
 *     - Rewrites bare paths sent by redirected Firebase SDKs
 *       (/identitytoolkit/v3/relyingparty/*, /v1/accounts:*, /v1/token)
 *       to the prefixed routes expected by the Auth Emulator.
 *     - Automatically blocks /, /emulator/*, open signup, and batch endpoints
 *       for proxied external requests carrying X-Forwarded-For, X-Forwarded-Proto,
 *       X-External-Proxy, or CF-Connecting-IP.
 *  2. lib/emulator/auth/operations.js
 *     - Replaces plaintext `fakeHash:salt=...:password=...` with salted
 *       crypto.scryptSync unless ARC_LEGACY_FAKE_HASH=1 is set at runtime.
 */

import fs from "node:fs";
import path from "node:path";

const AUTH_DIR =
  process.env.FIREBASE_AUTH_DIR ||
  "/usr/local/lib/node_modules/firebase-tools/lib/emulator/auth";

function assertReplace(filePath, target, replacement, label) {
  const src = fs.readFileSync(filePath, "utf8");
  const parts = src.split(target);
  if (parts.length !== 2) {
    throw new Error(
      `[${label}] Expected exactly 1 match in ${filePath}, found ${parts.length - 1}`
    );
  }
  fs.writeFileSync(filePath, parts[0] + replacement + parts[1], "utf8");
  console.log(`[patch-firebase] OK: ${label}`);
}

const serverPath = path.join(AUTH_DIR, "server.js");
const operationsPath = path.join(AUTH_DIR, "operations.js");

assertReplace(
  serverPath,
  '    const app = express();\n',
  `    const app = express();
    app.use((req, _, next) => {
        console.log(\`[CATCHALL] \${req.method} \${req.originalUrl}\`);
        next();
    });
    app.use((req, res, next) => {
        const isExternal = Boolean(
            req.headers["x-external-proxy"] ||
            req.headers["cf-connecting-ip"] ||
            req.headers["x-forwarded-for"] ||
            req.headers["x-forwarded-proto"]
        );
        if (!isExternal) return next();
        const p = (req.path || "").toLowerCase();
        if (
            p === "/" ||
            p.startsWith("/emulator") ||
            p.includes("signupnewuser") ||
            p.includes("accounts:signup") ||
            p.includes("batchget") ||
            p.includes("batchcreate") ||
            p.includes("downloadaccount") ||
            p.includes("uploadaccount")
        ) {
            return res.status(403).json({ error: { code: 403, message: "FORBIDDEN" } });
        }
        next();
    });
`,
  "server.js catchall logger + proxied external request guard"
);

assertReplace(
  serverPath,
  `function registerLegacyRoutes(app) {
    const relyingPartyPrefix = "/www.googleapis.com/identitytoolkit/v3/relyingparty/";
    const v1Prefix = "/identitytoolkit.googleapis.com/v1/";
`,
  `function registerLegacyRoutes(app) {
    const relyingPartyPrefix = "/www.googleapis.com/identitytoolkit/v3/relyingparty/";
    const v1Prefix = "/identitytoolkit.googleapis.com/v1/";
    const bareLegacyPrefix = "/identitytoolkit/v3/relyingparty/";
    const bareV1Prefix = "/v1/";
    app.use((req, _, next) => {
        console.log(\`[auth-req] \${req.method} \${req.url}\`);
        if (!req.url.startsWith(bareLegacyPrefix) && /^\\/[^\\/]+\\/.*?identitytoolkit\\/v3\\/relyingparty\\//.test(req.url)) {
            req.url = req.url.replace(/^\\/[^\\/]+\\/.*?(?=identitytoolkit\\/)/, "/");
        }
        if (req.url.startsWith(bareLegacyPrefix)) {
            req.url = req.url.replace(bareLegacyPrefix, relyingPartyPrefix);
        } else if (req.url.startsWith(bareV1Prefix) && req.url.includes("accounts:")) {
            req.url = req.url.replace(bareV1Prefix, v1Prefix);
        } else if (req.url.startsWith(bareV1Prefix) && req.url.includes("token")) {
            req.url = req.url.replace(bareV1Prefix, "/securetoken.googleapis.com/v1/");
        }
        next();
    });
`,
  "server.js bare-path legacy/v1/token route rewriter"
);

assertReplace(
  operationsPath,
  `function hashPassword(password, salt) {
    return \`fakeHash:salt=\${salt}:password=\${password}\`;
}`,
  `function hashPassword(password, salt) {
    if (process.env.ARC_LEGACY_FAKE_HASH === "1") {
        return \`fakeHash:salt=\${salt}:password=\${password}\`;
    }
    return "scrypt:" + require("crypto").scryptSync(String(password), String(salt), 32).toString("hex");
}`,
  "operations.js scryptSync password hashing"
);
