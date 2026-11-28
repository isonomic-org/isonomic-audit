Deno.serve((req) => new Response("hi"))
Deno.serve({ port: 8000 }, handler)
router.get("/users", (ctx) => {})
router.post('/api/users', createUser)
router.use(authMiddleware)
router.delete("/u/:id", removeUser)
import { Application, Router } from "https://deno.land/x/oak/mod.ts";
const url = ctx.request.url;
const body = await ctx.request.body().value
const auth = ctx.request.headers.get("Authorization")