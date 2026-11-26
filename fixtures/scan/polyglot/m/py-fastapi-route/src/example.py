@app.get("/users")
@router.post("/items", response_model=Item)
@api.put("/things/{id}")
@app.delete("/users/{user_id}")
   @router.patch("/x")
@app.websocket("/ws")
router = APIRouter(prefix="/v1")
def read_user(user_id: int, current = Depends(get_current_user)):
def admin(current_user = Security(get_current_active_user, scopes=["admin"])):