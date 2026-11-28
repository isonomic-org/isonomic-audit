lambda_runtime::run(service_fn(handler)).await?;
lambda_runtime::run( service_fn ( my_handler ) ).await?;
async fn handler(event: LambdaEvent<Request>) -> Result<Response, Error> {}
let event: LambdaEvent<ApiGatewayProxyRequest> = e;
use aws_lambda_events::event::apigw::ApiGatewayProxyRequest;
aws_lambda_events::sqs::SqsEvent