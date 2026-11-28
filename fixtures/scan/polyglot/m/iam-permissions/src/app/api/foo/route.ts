export const POST = withAuthentication(handler, opts);
const wrapped = withAuthentication(handler);
const a = Action.READ_PROJECT.with(Resource.PROJECT);
if (Action.UPDATE_TEAM && Resource.TEAM) ok();
const opts = { permissions: [Action.READ.PROJECT] };
permissions: [