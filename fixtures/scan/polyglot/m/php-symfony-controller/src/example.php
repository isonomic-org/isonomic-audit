#[Route('/users', name: 'users_index', methods: ['GET'])]
#[ Route("/api/items/{id}", methods: ["GET", "POST"]) ]
class UsersController extends AbstractController { }
class PostController extends AbstractController
{
    public function index(): Response {}
}
#[IsGranted('ROLE_ADMIN')]
#[ IsGranted ( 'ROLE_USER' )]
#[AsEventListener(event: 'kernel.request')]
#[AsMessageHandler()]
$user = $this->getUser();
if ($this->getUser() === null) { throw new AccessDeniedException(); }