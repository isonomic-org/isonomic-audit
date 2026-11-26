    def on_get(self, req, resp):
    def on_post(self, req, resp):
    def on_put(self, req, resp, id):
    def on_delete(self, req, resp, id):
    def on_patch(self, req, resp):
app = falcon.App()
api = falcon.API()
app.add_route("/users", UserResource())
name = req.params.get("name")
data = req.media
q = req.get_param("q")