final router = Router();
var app = Router()..get('/', (req) => Response.ok('hi'));
router.get('/users', listUsers);
router.post('/users', (Request req) async => Response.ok(''));
router.put('/users/<id>', updateUser);
router.patch('/users/<id>', patchUser);
router.delete('/users/<id>', deleteUser);
router.head('/health', healthCheck);
router.options('/cors', corsHandler);
router.all('/<ignored|.*>', notFound);
Response handler(Request request) { return Response.ok(''); }
Future<Response> _users(Request req) async { return Response.ok(''); }
final pipeline = Pipeline().addMiddleware(logRequests()).addHandler(router);