get :status do
post :create do
put :update do
patch :rename do
delete :destroy do
resource :users do
before do
  user = User.find(declared(params)[:id])