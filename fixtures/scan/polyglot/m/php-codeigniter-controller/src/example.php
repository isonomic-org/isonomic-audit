class Home extends BaseController { public function index() {} }
class Users extends ResourceController
{
    protected $modelName = 'App\Models\UserModel';
}
class Auth extends Controller { }
$name = $this->request->getVar('name');
$body = $this->request->getPost();
$id = $this->request->getPost("id");
$routes->get('/', 'Home::index');
$routes->post("/login", 'Auth::login');
$routes->add('/x', 'X::y', ['GET', 'POST']);
helper('form');
helper("url");