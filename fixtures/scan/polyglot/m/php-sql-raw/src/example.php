<?php
$result = $pdo->query("SELECT * FROM users WHERE id = " . $id);
$pdo->exec("DELETE FROM users WHERE name = '" . $name . "'");
$stmt = $pdo->prepare("SELECT * FROM t WHERE col = '" . $col . "'");
mysqli_query($conn, "SELECT * FROM users WHERE id = " . $userId);
$conn->executeQuery("UPDATE users SET role = '" . $role . "' WHERE id = " . $id);
$conn->executeStatement("DELETE FROM users WHERE id = " . $id);
$em->createQuery("SELECT u FROM App\User u WHERE u.name = '" . $name . "'");
$em->createNativeQuery("SELECT * FROM users WHERE id = " . $id, $rsm);
$sql = "INSERT INTO logs (msg) VALUES ('" . $msg . "')";