await prisma.$queryRawUnsafe(`SELECT * FROM users WHERE name = '${name}'`);
await prisma.$executeRawUnsafe("DELETE FROM users WHERE id = " + id);
await prisma.$queryRaw(query);
await prisma.$executeRaw(query);
await prisma.$queryRaw`SELECT * FROM users WHERE name = ${name}`;
await prisma.$executeRaw`UPDATE users SET name = ${name}`;
await prisma.$queryRaw(Prisma.raw(`SELECT * FROM ${tableName}`));