sqlx::query(&format!("SELECT * FROM users WHERE id = {}", id)).fetch_one(&pool).await?
sqlx::query_as::<_, User>(&format!("SELECT * FROM users WHERE name = '{}'", name)).fetch_all(&pool).await?
sqlx::query(&format!("DELETE FROM users WHERE id = {}", id)).execute(&pool).await?
diesel::sql_query(format!("SELECT * FROM users WHERE id = {}", id)).load(conn)?
Statement::from_string(DbBackend::Postgres, format!("SELECT * FROM x WHERE y = '{}'", y))
conn.execute(&format!("DELETE FROM users WHERE id = {}", id), [])?