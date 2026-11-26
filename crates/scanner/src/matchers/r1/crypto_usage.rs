// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/crypto-usage.ts`.

use crate::prelude::*;

pub struct CryptoUsage;

impl Matcher for CryptoUsage {
    fn slug(&self) -> &str {
        "crypto-usage"
    }

    fn description(&self) -> &str {
        "Any file that uses cryptographic primitives (sign/verify/encrypt/hash/HMAC/random/key-derivation) — wide net for AI review"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Normal
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.go", "**/*.{ts,tsx,js,jsx,mjs,cjs}", "**/*.py"]
    }

    fn examples(&self) -> &[&str] {
        &[
            "import \"crypto/aes\"",
            "import \"crypto/sha256\"",
            "import \"golang.org/x/crypto/bcrypt\"",
            "const crypto = require('node:crypto');",
            "import jwt from \"jsonwebtoken\";",
            "import { SignJWT } from \"jose\";",
            "const hash = crypto.subtle.digest(\"SHA-256\", data);",
            "from cryptography.hazmat.primitives import hashes",
            "import hashlib",
            "sig := ed25519.Sign(priv, msg)",
            "cipher := rsa.EncryptPKCS1v15(rand, pub, msg)",
            "r, s, err := ecdsa.Sign(rand, key, hash)",
            "mac := hmac.New(sha256.New, key)",
            "block, _ := aes.NewCipher(key)",
            "gcm, _ := cipher.NewGCM(block)",
            "if subtle.ConstantTimeCompare(a, b) == 1 { }",
            "cert, _ := x509.ParseCertificate(der)",
            "tls.Config{ MinVersion: tls.VersionTLS12 }",
            "h := sha256.New()",
            "const hash = createHash('sha256');",
            "const buf = randomBytes(32);",
            "const id = randomUUID();",
            "const key = pbkdf2Sync(password, salt, 100000, 64, 'sha512');",
            "scrypt(password, salt, 64, (err, key) => {});",
            "if (timingSafeEqual(a, b)) ok();",
            "const sig = jwt.sign({ id: 1 }, secret);",
            "const out = await jose.jwtVerify(token, key);",
            "await crypto.subtle.encrypt({ name: \"AES-GCM\", iv }, key, data);",
            "import hmac\nmac = hmac.new(key, msg, hashlib.sha256)",
            "import secrets\ntoken = secrets.token_hex(16)",
            "import hashlib\nh = hashlib.sha256(b\"abc\")",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        // PORT-PENDING: statement const lines = content.split("\n");
        let _ = (content, file_path);
        Vec::new()
    }
}
