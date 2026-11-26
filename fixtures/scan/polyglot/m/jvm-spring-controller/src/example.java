@RestController
@Controller
@GetMapping("/users")
@PostMapping("/login")
@PutMapping
@PatchMapping("/items/{id}")
@DeleteMapping("/items/{id}")
@RequestMapping(value = "/api", method = RequestMethod.GET)
@PreAuthorize("hasRole('ADMIN')")
http.authorizeRequests().antMatchers("/public/**").permitAll();
.antMatcher("/admin/**")