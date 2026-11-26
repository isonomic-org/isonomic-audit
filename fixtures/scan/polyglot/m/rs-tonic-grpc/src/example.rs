#[tonic::async_trait]
#[ tonic::async_trait ]
impl Greeter for MyGreeter {
impl UserService for UserServiceImpl {
async fn say_hello(&self, request: Request<HelloRequest>) -> Result<Response<HelloReply>, Status> {
let response: Response<UserReply> = ...;
return Err(Status::unauthenticated("missing token"));
Status::permission_denied("forbidden")
Status::invalid_argument("bad input")