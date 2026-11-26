exports.handler = async (event, context) => { return { statusCode: 200 } }
exports.handler = (event, context, callback) => callback(null, {})
def lambda_handler(event, context):
    return {"statusCode": 200}
public class Handler implements RequestHandler<APIGatewayProxyEvent, APIGatewayProxyResponseEvent> {}
class MyHandler implements RequestHandler<S3Event, String> { }
import { APIGatewayProxyEvent, APIGatewayProxyResult } from "aws-lambda";
const evt: APIGatewayV2Event = event;
const claims = event.requestContext.authorizer.claims;