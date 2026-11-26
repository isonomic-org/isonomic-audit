    Route("/users", endpoint=user_list),
    Route('/items/{id}', items, methods=["GET"]),
    Mount("/static", app=StaticFiles(directory="static")),
    Mount('/api', routes=api_routes),
    WebSocketRoute("/ws", endpoint=ws_endpoint),
app.add_middleware(AuthenticationMiddleware, backend=BasicAuthBackend())
from starlette.middleware.authentication import AuthenticationMiddleware