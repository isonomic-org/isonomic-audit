Route::get('/users', [UsersController::class, 'index']);
Route::post("/login", [AuthController::class, "login"])->middleware('guest');
Route::match(['get', 'post'], '/x', $handler);
Route::resource('posts', PostsController::class);
Route::group(['middleware' => 'auth'], function () { /* ... */ });
class UsersController extends Controller { public function show($id) {} }
Route::get('/me', fn () => auth()->user())->middleware('auth:sanctum');
$data = $request->all();
DB::raw("COUNT(*) as total")
User::whereRaw('LOWER(email) = ?', [$email])->orderByRaw('created_at DESC')->selectRaw('id, name');