let app = Route::new().at("/hello", get(hello));
Route::new().at("/users/:id", get(show_user).post(update_user))
Route::new().at("/login", post(login_handler))
#[handler]
#[ handler ]
let route = get(index);
Route::new().at("/items", post(create_item).delete(delete_item))
let r = patch(handler);