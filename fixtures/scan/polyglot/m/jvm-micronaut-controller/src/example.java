@Controller("/users")
@Controller ( "/api/v1" )
@Get("/{id}")
@Post("/")
@Put("/{id}")
@Patch("/{id}")
@Delete("/{id}")
@Head("/health")
@Options("/items")
@Secured("ROLE_ADMIN")
@PermitAll
public User getUser(Authentication authentication) {
fun me(Authentication auth): UserDto {