export default { async fetch(req, env, ctx) { return new Response("ok") } }
export default { fetch(request, env, ctx) { return new Response() } }
addEventListener('fetch', (event) => { event.respondWith(handle(event.request)) })
addEventListener("fetch", e => e.respondWith(handler(e.request)))
const value = await env.MY_KV.get("key")
const obj = env.R2_BUCKET
const secret = env.API_TOKEN
const cache = caches.default
const c = await caches.open("v1")