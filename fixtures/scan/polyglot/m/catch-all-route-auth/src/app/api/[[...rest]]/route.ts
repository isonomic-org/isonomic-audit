export async function GET(request) { return Response.json({}) }
export async function POST(request: Request) { const body = await request.json(); return Response.json(body) }
export const PUT = async (req) => Response.json({})
export const PATCH = async (req: Request) => Response.json({})
export function DELETE(request) { return new Response(null, { status: 204 }) }
export async function GET() { await requireAuth(); return Response.json({}) }