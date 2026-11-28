stmt.executeQuery("SELECT * FROM users WHERE id = " + userId);
stmt.executeQuery("SELECT * FROM x WHERE y = '" + name + "'")
stmt.executeUpdate("DELETE FROM users WHERE id = " + id)
Connection conn = DriverManager.getConnection(url);
connection.prepareStatement("SELECT * FROM users WHERE name = '" + name + "'")
em.createNativeQuery("SELECT * FROM users WHERE id = " + id)
em.createQuery("FROM User u WHERE u.name = '" + name + "'")
session.createSQLQuery("SELECT * FROM x WHERE col = '" + col + "'")
jdbcTemplate.query("SELECT * FROM users WHERE id = " + id, mapper)
jdbcTemplate.update("UPDATE users SET role = '" + role + "' WHERE id = " + id)
@Select("SELECT * FROM users WHERE id = ${id}")
val rows = exec("SELECT * FROM users WHERE name = '${name}'")
val sql = "SELECT * FROM t WHERE col = '${input}'"
DSL.field("a." + col)