class SiteController extends Controller { }
class UsersController extends ActiveController
{
    public $modelClass = 'app\models\User';
}
class ApiController extends RestController { }
public function actionIndex() { return $this->render('index'); }
public function actionCreate ($id) { /* ... */ }
public function actionViewProfile() { }
public function behaviors() {
    return [
        'access' => ['class' => AccessControl::class],
    ];
}
'authenticator' => ['class' => HttpBearerAuth::class, 'except' => ContentNegotiator::class],
return ['access' => ['class' => AccessControl::class, 'rules' => []]];