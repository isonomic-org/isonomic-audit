http.HandleFunc("/users", usersHandler)
http.Handle("/api/", apiHandler)
mux.HandleFunc("/login", loginHandler)
mux.Handle("/static/", fs)
r.GET("/users/:id", getUser)
router.POST("/items", createItem)
app.PUT("/users/:id", updateUser)
e.DELETE("/items/:id", deleteItem)
func usersHandler(w http.ResponseWriter, r *http.Request) {
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {