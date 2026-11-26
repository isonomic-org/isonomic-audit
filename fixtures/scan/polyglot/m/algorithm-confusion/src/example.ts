const decoded = jwt.verify(token, secret);
const result = await jwtVerify(token, key);
const claims = verifyJwt(token, publicKey);
local ok = jwt_obj:verify(secret, token)
jwt.verify(token, key, { algorithms: ["RS256"] });
await jwtVerify(token, jwks, { algorithm: "HS256" });