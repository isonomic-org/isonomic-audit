@Path("/users")
@Path ( "/api/v1/items" )
@GET
@POST
@PUT
@PATCH
@DELETE
@HEAD
@OPTIONS
@RolesAllowed("admin")
@PermitAll
public User getUser(@PathParam("id") String id) {
void search(@QueryParam("q") String q) {
void custom(@HeaderParam("X-Auth") String token) {
void submit(@FormParam("name") String name) {
void session(@CookieParam("sid") String sid) {