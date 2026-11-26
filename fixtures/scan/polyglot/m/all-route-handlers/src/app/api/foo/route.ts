export async function GET(request) { return Response.json({}) }
export async function POST(request: Request) { return Response.json({ ok: true }) }
export const PUT = async (req) => Response.json({})
export const PATCH = async (req: Request) => Response.json({})
export function DELETE(request) { return new Response(null, { status: 204 }) }
export async function HEAD(request) { return new Response() }
export const OPTIONS = (req) => new Response()
export default async function (req, res) { res.json({}) }
export default function (req, res) { res.send('ok') }