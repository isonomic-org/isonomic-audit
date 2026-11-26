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
        if jre!(r"_test\.go$").is_match(file_path)
            || jre!(r"\.(test|spec)\.(ts|tsx|js|jsx|mjs|cjs)$").is_match(file_path)
            || jre!(r"(?:^|\/)__tests__\/").is_match(file_path)
            || jre!(r"\.d\.ts$").is_match(file_path)
            || jre!(r"(?:^|\/)gen\/").is_match(file_path)
        {
            return Vec::new();
        }
        let patterns = [
            // Imports.
            (
                jre!(
                    r#""crypto\/(?:aes|cipher|des|dsa|ecdh|ecdsa|ed25519|elliptic|hmac|md5|rand|rc4|rsa|sha1|sha256|sha512|subtle|x509|tls)""#
                ),
                "Go crypto/* import",
            ),
            (jre!(r#""golang\.org\/x\/crypto\/"#), "Go golang.org/x/crypto import"),
            (jre!(r#"(?:require|from)\s*\(?\s*['"](?:node:)?crypto['"]"#), "Node crypto import"),
            (
                jre!(
                    r#"(?:require|from)\s*\(?\s*['"](?:crypto-js|tweetnacl|@noble\/[\w-]+|jose|jsonwebtoken|bcrypt|bcryptjs|argon2|scrypt|tweetsodium|libsodium-wrappers|node-forge|elliptic|sjcl)['"]"#
                ),
                "JS crypto library import",
            ),
            (jre!(r"crypto\.subtle\.\w+"), "Web Crypto API (crypto.subtle.*)"),
            (
                jre!(
                    r"^\s*(?:from|import)\s+(?:cryptography|hashlib|hmac|secrets|Crypto|nacl|jwt|passlib|bcrypt|argon2|pycryptodome)\b",
                    "m"
                ),
                "Python crypto import",
            ),
            // Call sites.
            (jre!(r"\bed25519\.(Sign|Verify|GenerateKey|NewKeyFromSeed)\s*\("), "Go ed25519 op"),
            (jre!(r"\brsa\.(Encrypt|Decrypt|Sign|Verify)\w*\s*\("), "Go RSA op"),
            (jre!(r"\becdsa\.(Sign|Verify|GenerateKey)\w*\s*\("), "Go ECDSA op"),
            (jre!(r"\bhmac\.(New|Equal)\s*\("), "Go HMAC op"),
            (jre!(r"\baes\.NewCipher\s*\("), "Go AES init"),
            (
                jre!(
                    r"\bcipher\.New(?:GCM|CBCEncrypter|CBCDecrypter|CFBEncrypter|CFBDecrypter|CTR|OFB)\s*\("
                ),
                "Go cipher mode",
            ),
            (
                jre!(r"\bsubtle\.ConstantTime(?:Compare|Eq|Select|ByteEq|Copy|LessOrEq)\s*\("),
                "Go subtle compare",
            ),
            (jre!(r"\bx509\.(Parse|Create|Verify)\w*\s*\("), "Go x509 op"),
            (jre!(r"\btls\.(Config|Certificate|Dial|Listen|Server|Client)\s*[({]"), "Go TLS op"),
            (jre!(r"\b(?:sha256|sha512|sha1|md5)\.(?:New|Sum\d*)\s*\("), "Go hash op"),
            (
                jre!(
                    r"\bcreate(?:Hash|Hmac|Cipher(?:iv)?|Decipher(?:iv)?|Sign|Verify|PrivateKey|PublicKey|SecretKey|DiffieHellman|ECDH)\s*\("
                ),
                "Node crypto.create*",
            ),
            (jre!(r"\brandomBytes\s*\("), "Node randomBytes"),
            (jre!(r"\brandomUUID\s*\("), "Node randomUUID"),
            (jre!(r"\bpbkdf2(?:Sync)?\s*\("), "Node pbkdf2"),
            (jre!(r"\bscrypt(?:Sync)?\s*\("), "Node scrypt"),
            (jre!(r"\btimingSafeEqual\s*\("), "Node timingSafeEqual"),
            (
                jre!(r"\bcrypto\.(?:sign|verify|hkdf|generateKeyPair(?:Sync)?|diffieHellman)\s*\("),
                "Node crypto op",
            ),
            (jre!(r"\bjwt\.(sign|verify|decode)\s*\("), "JWT sign/verify"),
            (
                jre!(
                    r"\bjose\.(SignJWT|jwtVerify|importJWK|importSPKI|importPKCS8|compactSign|compactVerify|flattenedSign|flattenedVerify|generalSign|generalVerify|EncryptJWT|jwtDecrypt|EncryptSHE|compactDecrypt|flattenedDecrypt|generalDecrypt|CompactEncrypt|FlattenedEncrypt|GeneralEncrypt)\b"
                ),
                "jose lib",
            ),
            (
                jre!(
                    r"\bcrypto\.subtle\.(encrypt|decrypt|sign|verify|digest|generateKey|deriveKey|deriveBits|importKey|exportKey|wrapKey|unwrapKey)\s*\("
                ),
                "Web Crypto subtle.*",
            ),
            (
                jre!(
                    r"\bhashlib\.(?:md5|sha1|sha224|sha256|sha384|sha512|blake2\w*|pbkdf2_hmac)\s*\("
                ),
                "Python hashlib",
            ),
            (jre!(r"\bhmac\.(?:new|compare_digest|HMAC)\s*\("), "Python hmac"),
            (
                jre!(
                    r"\bsecrets\.(token_bytes|token_hex|token_urlsafe|randbelow|choice|compare_digest|SystemRandom)\s*\("
                ),
                "Python secrets",
            ),
        ];
        labeled_lines("crypto-usage", &patterns, content, 5)
    }
}
