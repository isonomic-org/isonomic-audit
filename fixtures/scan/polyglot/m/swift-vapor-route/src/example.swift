app.get("hello") { req in return "hi" }
app.post("users") { req async throws -> User in }
app.put("users", ":id") { req in }
app.patch("users", ":id") { req in }
app.delete("users", ":id") { req in }
app.on(.POST, "upload", body: .stream) { req in }
let protected = app.grouped(User.guardMiddleware())
let secured = routes.grouped(Token.authenticator())
let id = req.parameters.get("id")
let q = try req.query.decode(Search.self)
let body = try req.content.decode(User.self)
let user = try req.auth.require(User.self)
let auth = req.headers.bearerAuthorization
final class UserController: RouteCollection {}
class AdminController : RouteCollection {