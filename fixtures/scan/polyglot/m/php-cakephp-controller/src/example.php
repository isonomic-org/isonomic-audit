class UsersController extends AppController { }
class PostsController extends AppController
{
    public function index() {}
}
$this->Auth->allow(['login', 'register']);
$this->Auth->allow();
$this->loadComponent('Auth', ['authenticate' => ['Form']]);
$this->loadComponent("Auth");
$data = $this->request->getData();
$name = $this->request->getData('name');
$this->Flash->success(__('Saved.'));
$this->Flash->error('Failed');