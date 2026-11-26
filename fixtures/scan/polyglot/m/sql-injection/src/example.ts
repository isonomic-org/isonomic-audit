const q = `SELECT * FROM users WHERE id = ${id}`;
const q = `INSERT INTO logs (msg) VALUES (${msg})`;
const q = `UPDATE users SET name = ${name} WHERE id = 1`;
const q = `DELETE FROM items WHERE id = ${id}`;
const q = "SELECT * FROM t WHERE id =" + id;
const q = "INSERT INTO t VALUES (" + v + ")";
const q = "UPDATE t SET x = " + v;
const q = "DELETE FROM t WHERE id =" + id;
db.query(`SELECT ${col} FROM t`);
knex.raw(`SELECT ${col} FROM t`);
const c = `SELECT * FROM t WHERE name LIKE ${pat}`;
const c = `SELECT * FROM t WHERE name LIKE '%${pat}%'`;
const c = `SELECT * FROM t WHERE name RLIKE ${pat}`;
executeQuery(`SELECT * FROM t WHERE id = ${id}`);
sql.raw(rawString)
const r = sql`SELECT * FROM t WHERE id = ${id}`;