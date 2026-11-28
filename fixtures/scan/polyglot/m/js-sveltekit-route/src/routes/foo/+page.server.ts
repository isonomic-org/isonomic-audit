export const GET = async ({ request }) => json({});
export async function POST({ request }) { return new Response(); }
export const PUT = async () => json({});
export async function DELETE({ params }) {}
export const load = async ({ locals }) => ({ user: locals.user });
export async function load({ params, fetch }) {}
export const actions = { default: async ({ request }) => {} };
throw redirect(302, "/login");
throw error(401, "unauthorized");
return fail(400, { message });