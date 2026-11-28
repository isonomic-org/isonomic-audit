app.get("/users", (req, res) => res.json({}));
app.post('/login', async (req, res, next) => {})
app.put("/items/:id", handler);
app.delete("/x", handler)
app.all("*", catchAll)
router.use(authMiddleware);
router.get("/health", (req, res) => res.send("ok"))
const r = express.Router();
function handle(req, res, next) { res.send(""); }
const h = ( req , res , next ) => res.end();