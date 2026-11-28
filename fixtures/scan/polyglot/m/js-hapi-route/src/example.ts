const server = Hapi.server({ port: 3000 });
server.route({ method: "GET", path: "/", handler });
server.route({
  method: 'POST',
  path: '/login',
  handler,
});
server.route({ method: "GET", path: "/x", options: { auth: false } });
options: { auth: 'jwt' }
strategy: "session"