withMutex(() => doStuff());
withUserMutex(() => updateUser(id));
withLock(key, () => criticalSection());
withDistributedLock(key, fn);
withTransaction(async (tx) => {
  await tx.user.update({ id });
});
withDbTransaction(fn);
redis.get("key");
redis.set(key, value);
prisma.user.findUnique({ where: { id } });
prisma.session.delete({ where: { id } });
db.users.findOne({ id });
db.posts.update({ id });