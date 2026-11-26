defmodule MyAppWeb.UserController do
  use MyAppWeb, :controller
end
  use MyAppWeb, :controller
  use MyAppWeb, :live_view
defmodule MyAppWeb.HomeLive do
  use MyAppWeb, :live_view
end
  get "/users", UserController, :index
  post "/users", UserController, :create
  live "/dashboard", DashboardLive, :index
  pipeline :api do
    plug :accepts, ["json"]
  end
    plug :authenticate_user
Repo.query!("SELECT * FROM users WHERE id = $1", [id])