get '/users' do
post "/login" do
put '/items/:id' do
patch "/profile" do
delete '/sessions/:id' do
options "/api" do
head '/healthz' do
before do
  halt 401, 'unauthorized'
name = params[:name]