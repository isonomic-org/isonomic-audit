routing {
routing { get("/") { call.respondText("hi") } }
get("/users") {
post("/login") {
put("/items/{id}") {
patch("/items/{id}") {
delete("/items/{id}") {
authenticate("jwt") {
authenticate("auth-session") { get("/me") { ... } }
val body = call.receive<UserDto>()
val multipart = call.receive<Multipart>()