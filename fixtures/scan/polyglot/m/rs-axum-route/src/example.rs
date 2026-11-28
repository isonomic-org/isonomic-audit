let app = Router::new();
Router::new().route("/users", get(list_users))
app.route("/login", post(login_handler))
.route("/items/:id", patch(update_item))
.nest("/api", api_router)
.merge(admin_routes)
async fn handler(Extension(user): Extension<CurrentUser>) {}
async fn handler(State(pool): State<PgPool>) {}
async fn handler(Path(id): Path<u32>) {}
async fn handler(Query(params): Query<Filter>, Json(body): Json<CreateUserDto>) {}