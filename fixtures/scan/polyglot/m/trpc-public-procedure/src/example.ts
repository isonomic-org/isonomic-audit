export const listUsers = publicProcedure.query(({ ctx }) => {
  return ctx.prisma.user.findMany({ where: { id: ctx.session.user.id } });
});
publicProcedure.input(z.object({})).mutation(({ ctx }) => {
  return ctx.user.id;
});
publicProcedure.input(schema).query(async ({ ctx, input }) => {
  const userId = ctx.userId;
  return userId;
});
publicProcedure.use(async ({ ctx, next }) => {
  if (!ctx.session) throw new Error();
  return next();
});
export const getMe = publicProcedure.query(({ ctx }) => {
  return ctx.currentUser;
});
publicProcedure.mutation(async ({ ctx }) => {
  return getSession(ctx);
});