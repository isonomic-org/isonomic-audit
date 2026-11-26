res.setHeader("Access-Control-Allow-Origin", "*");
headers: { "Access-Control-Allow-Origin": "*" }
res.setHeader("Access-Control-Allow-Origin", req.headers.origin);
headers["Access-Control-Allow-Origin"] = origin;
headers["Access-Control-Allow-Credentials"] = "true"; headers["Access-Control-Allow-Origin"] = origin;
app.use(cors({ origin: true, credentials: true }));
add_header Access-Control-Allow-Origin $http_origin;