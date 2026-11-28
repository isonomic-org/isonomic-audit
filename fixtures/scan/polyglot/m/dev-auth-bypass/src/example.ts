app.post("/auth/dev", (req, res) => {
  res.json({ token: "dev-token" });
});
router.get("/dev/login", handler);
app.post("/test/auth/login", handler);
if (NODE_ENV === "development") return skipAuthMiddleware();
if (NODE_ENV === "test") return mockAuthResponse();
function shouldBypassAuth() { return skipAuthHandler() && NODE_ENV; }
if (isDev) {
  ctx.user = { id: 1, role: "admin" };
}
if (IS_TEST) return adminUser;
const token = headers.get("test-token") || "";
if (apiKey === "test_api_key_12345") return ok();
const session = createMockSession({ userId: 1 });
await autoLogin(req);
useFakeAuth(req);