class UsersController < ApplicationController
class PostsController < BaseController
  before_action :authenticate_user!, only: [:show, :edit]
  skip_before_action :verify_authenticity_token
resources :articles
get "/health", to: "health#index"
post '/login', to: 'sessions#create'
match "/legacy", to: "legacy#show", via: [:get, :post]
params.require(:user).permit(:email, :name)