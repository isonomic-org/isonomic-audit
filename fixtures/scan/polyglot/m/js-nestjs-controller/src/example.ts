@Controller("users")
export class UsersController {}
@Controller('/api')
@Get(":id")
findOne() {}
@Post('login')
login() {}
@Put("/x")
update() {}
@Patch(':id') patch() {}
@Delete("/y")
remove() {}
@All("*")
catchAll() {}
@UseGuards(JwtGuard)
@Public()
open() {}
findOne(@Body() body: any) {}