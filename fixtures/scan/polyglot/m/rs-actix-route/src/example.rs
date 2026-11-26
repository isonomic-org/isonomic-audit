#[get("/users/{id}")]
#[post("/login")]
#[ delete ( "/items/{id}" ) ]
let app = App::new();
App::new().service(index)
cfg.service(index);
web::scope("/api/v1")
async fn handler(path: web::Path<u32>) -> impl Responder {}
async fn create(payload: web::Json<UserDto>) {}
data: web::Data<AppState>