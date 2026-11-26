class Show < Hanami::Action
class Create < App::Action
  def handle(request, response)
  def handle( request , response )
  include Deps["repositories.user_repo"]
  include Deps['services.mailer']