#[get("/world")]
#[post("/login")]
#[ put ( "/items/<id>" ) ]
#[delete("/users/<id>")]
rocket::routes![index, login, logout]
rocket.mount("/api", routes![hello])
fn create(form: Form<NewUser>) -> Status {}
fn show(id: u32, query: Query<Filter>) -> Json<User> {}