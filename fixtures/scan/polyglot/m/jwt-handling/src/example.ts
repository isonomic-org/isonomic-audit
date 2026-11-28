import { jwtVerify } from "jose"; await jwtVerify(token, key);
import jwt from "jsonwebtoken"; jwt.verify(token, key);
await verifyJwt(token); // jwt
import { SignJWT } from "jose"; new SignJWT({}).sign(key);
import jwt from "jsonwebtoken"; jwt.sign(payload, key);
const j = jwtSign(payload); // jwt
const j = createBypassJwt(uid); // jwt
import { jwtDecrypt } from "jose"; await jwtDecrypt(token, key);
import { EncryptJWT } from "jose"; new EncryptJWT({}).encrypt(key);
const opts = { cookie: { secret: "x" } }; // jwt
const c = SESSION_COOKIE; // jwt
const c = USER_CACHE_COOKIE; // jwt
await refreshToken(); // jwt
force_refresh_access_token(); // jwt
const t = jwt.sign(p, k, { algorithm: "none" });
const t = jwt.sign(p, k, { alg: "none" });