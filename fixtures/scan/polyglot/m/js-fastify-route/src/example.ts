fastify.get("/", async () => "ok");
fastify.post('/users', handler)
app.put("/items/:id", async (req, reply) => {});
instance.register(authPlugin);
server.route({ method: "POST", url: "/x", handler })
app.route({ method: 'GET', url: '/y', handler });
fastify.addHook("preHandler", async (request, reply) => {});
app.addHook('onRequest', authHook)
instance.addHook("preValidation", validate);