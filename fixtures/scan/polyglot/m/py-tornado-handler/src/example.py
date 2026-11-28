class MainHandler(RequestHandler):
class UserHandler(tornado.web.RequestHandler):
    def get(self, user_id):
    def post(self):
    def put(self, id):
    def delete(self, id):
app = Application([(r"/", MainHandler), (r"/users/(.*)", UserHandler)])
    @tornado.web.authenticated