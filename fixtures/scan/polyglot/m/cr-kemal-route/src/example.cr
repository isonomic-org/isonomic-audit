get "/" do
  "Hello World!"
end
post "/users" do |env|
  env.params.json["name"]
end
put "/users/:id" do |env|
end
patch "/users/:id" do |env|
end
delete "/users/:id" do
end
options "/users" do
end
ws "/chat" do |socket|
end
before_all do |env|
  env.response.content_type = "application/json"
end
before_get do |env|
  env.response.content_type = "application/json"
end
before_post do |env|
end
before_put do
end
before_delete do
end
name = env.params.url["name"]
q = env.params.query["q"]
body = env.params.json["body"]
file = env.params.files["upload"]