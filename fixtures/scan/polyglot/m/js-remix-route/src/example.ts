export const loader = async ({ request }) => json({});
export const action = async ({ request }) => redirect("/x");
export async function loader({ request }) { return json({}); }
export async function action({ request }) {}
export default function Route() { return null; }
return json({ user }, { headers: { "Set-Cookie": session } });
await requireUserId(request);
const userId = await requireUser(request);