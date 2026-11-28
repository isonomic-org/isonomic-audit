const cacheKey = "u:" + req.headers.host;
const cache_key = host + ":" + path;
const cacheKey = req.headers["x-tenant"];
const cache_key = req.header("x-trace");
const cacheKey = url + req.query.foo;
const cache_key = JSON.stringify(query);
Vary: Accept-Language, Accept-Encoding
Vary: Cookie
ngx.shared.cache:set(ngx.var.host .. path, val)
ngx.shared.dict:set("k:" .. ngx.var.request_uri, val)
redis.set("cache:" + req.body.id, value);
redis.hset("cache:host", host, value);
store.set("cache:" + req.body.k, v);
kv.set("cache:" + host, blob);