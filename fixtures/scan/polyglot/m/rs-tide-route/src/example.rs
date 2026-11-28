app.at("/users").get(list_users);
app.at("/login").post(handle_login);
app.at("/items/:id").put(update_item);
app.at("/items/:id").delete(remove_item);
app.at("/all").all(any_handler);
let mut app = tide::new();
impl Middleware<State> for AuthGuard {
use tide::Middleware;