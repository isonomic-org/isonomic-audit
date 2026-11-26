export const GET: APIRoute = async ({ request }) => {}
export async function POST({ request }) { return new Response(null) }
export const PUT = ({ request }) => {}
export function DELETE({ params }) {}
export const ALL: APIRoute = async ({ request }) => {}
const url = Astro.request.url
const token = Astro.cookies.get("session")
const id = Astro.params.id
export const prerender = false
cookies.set("session", value, { httpOnly: true })