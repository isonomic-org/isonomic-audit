console.log("token", token);
console.error("failed:", apiKey);
console.warn("auth", refreshToken);
console.info("got", accessToken);
logger.info({ secret });
logger.error({ password });
migrationsLogger.warn({ apiKey });
log.debug({ credential });
({ token, foo })
({ secret: v })
JSON.stringify({ token: t });
throw new Error("token=" + token);
res.json({ token });
res.send({ secret });
return { error: "missing token" };
return { message: "credential rejected" };