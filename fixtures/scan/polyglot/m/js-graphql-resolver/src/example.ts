const resolvers = { Query: { user: () => null } }
const resolver = { Query: { me: () => null } }
Mutation: { createUser: async (_p, args) => ({}) }
Subscription: { onMessage: { subscribe: () => pubsub.asyncIterator("MSG") } }
@Query(() => User)
  async user() {}
@Mutation(() => Boolean)
  async deleteUser() {}
@Resolver(() => User)
class UserResolver {}
const userId = context.userId;
if (!context.user) throw new Error("unauth")