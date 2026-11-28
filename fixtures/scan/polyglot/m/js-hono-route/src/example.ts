const app = new Hono();
app.get("/users", (c) => c.json({}))
app.post('/login', async (c) => {})
app.put("/items/:id", handler);
app.delete("/x", handler)
app.use("*", authMiddleware);
router.all('/health', h)
c.req.query("page")
await c.req.json()
c.req.param("id")
await c.req.formData();