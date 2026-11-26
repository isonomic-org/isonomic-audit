class App < Roda
class Api < Roda
  r.get "users" do
  r.post "login" do
  r.put "items", Integer do |id|
  r.patch "profile" do
  r.delete "sessions" do
  r.on "api" do
  r.is "healthz" do
  r.root do
plugin :render
plugin :json_parser