functions.http('helloHttp', (req, res) => { res.send("hi") })
functions.http("api", async (req, res) => { res.json({}) })
functions.cloudEvent('myEvent', (event) => {})
functions.cloudEvent("pubsubHandler", handler)
@functions_framework.http
def hello_http(request):
    return "Hello"
functions.HTTP("HelloHTTP", helloHTTP)
const auth = req.headers.authorization
const t = req.get('Authorization')
const t = req.get("Authorization")