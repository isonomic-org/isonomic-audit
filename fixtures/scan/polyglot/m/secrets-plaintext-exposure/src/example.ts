console.log(plaintext);
console.info(decryptedValue);
console.warn(decryptedSecret);
console.error(decryptedEnv);
console.debug(decryptResponse.plaintext);
logger.info({ plaintext });
logger.error("got", decryptedSecret);
log.Info("plaintext=", plaintext)
log.Printf("got %s", plaintext)
ngx.log(ngx.ERR, plaintext)
zap.String("v", plaintext)
fmt.Errorf("err: %s", plaintext)
fmt.Println(decryptedValue)
span.setAttribute("v", plaintext);
span.recordException(decryptedSecret);
res.json({ value: decryptResponse.plaintext });
response.send(plaintext);
reply.send(decryptedValue);
ctx.body(plaintext);
throw new Error(`failed: ${plaintext}`);
new Error(plaintext);