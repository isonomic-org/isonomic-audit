Bun.serve({
  fetch(req) { return new Response("hi") }
})
Bun.serve({ port: 3000, async fetch(req) { return new Response() } })
async fetch(req) { return new Response("ok") }
fetch(request, server) { return new Response() }
const url = request.url
const method = request.method
const auth = request.headers.get("authorization")