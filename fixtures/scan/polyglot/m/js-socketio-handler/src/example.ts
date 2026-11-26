io.on('connection', (socket) => { console.log('hi') })
io.on("connection", socket => {})
socket.on('chat:message', (msg) => broadcast(msg))
socket.on("disconnect", () => {})
io.use((socket, next) => next())
const token = socket.handshake.auth.token
const ua = socket.handshake.headers["user-agent"]
const room = socket.handshake.query.room