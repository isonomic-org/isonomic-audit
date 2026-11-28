app.MapGet("/users", () => users);
app.MapPost("/login", (LoginDto body) => Login(body));
app.MapPut("/items/{id}", UpdateItem);
app.MapPatch("/items/{id}", PatchItem);
app.MapDelete("/items/{id}", DeleteItem);
app.MapMethods("/api", new[] { "GET", "POST" }, Handler);
app.MapGet("/admin", AdminHandler).RequireAuthorization();
app.MapGet("/public", PublicHandler).AllowAnonymous();
var builder = WebApplication.CreateBuilder(args);