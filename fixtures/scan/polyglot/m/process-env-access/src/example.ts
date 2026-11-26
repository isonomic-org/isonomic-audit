const url = process.env.DATABASE_URL;
const key = process.env.API_KEY ?? "fallback";
if (process.env.NODE_ENV === "development") doStuff();
const cfg = process.env["MY_VAR"];
const secret = process.env['SESSION_SECRET'];