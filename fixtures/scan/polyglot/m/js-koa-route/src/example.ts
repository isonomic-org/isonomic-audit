const app = new Koa();
router.get("/users", handler)
router.post('/login', handler);
router.put("/x", h)
router.del('/y', h)
app.use(authMiddleware)
import KoaRouter from "@koa/router";
const r = KoaRouter();
app.use(async (ctx, next) => { await next(); })
async (ctx) => ctx.body = {}
ctx.request.body
ctx.query.page
ctx.params.id
ctx.state.user
ctx.throw(401)