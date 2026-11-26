res.setHeader("X-Powered-By", "Express");
app.set('x-powered-by', false);
res.setHeader("Server", "nginx/1.21.0");
response.setHeader('server', 'apache');
res.setHeader("X-Debug", "true");
res.setHeader("X-Internal-Trace", id);
res.setHeader("X-Trace-Id", traceId);
add_header server_version $server_version;
add_header x-debug "1";
ngx.header["x-debug-info"] = "yes"
w.Header().Set("X-Debug", "true")
w.Header().Set("Server", "Custom/1.0")