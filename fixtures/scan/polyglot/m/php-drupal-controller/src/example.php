class UserController extends ControllerBase { public function view() {} }
class NodeListController extends ControllerBase
{
    public function build() { return []; }
}
requirements:
  _permission: 'access content'
requirements: { _permission: "access content" }
public function buildForm(array $form, FormStateInterface $form_state) { return $form; }
public function buildForm( array $form, FormStateInterface $form_state ) {}
$request = \Drupal::request();
$ip = \Drupal::request()->getClientIp();