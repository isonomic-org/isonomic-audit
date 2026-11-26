export function middleware(request) { return NextResponse.next() }
export async function middleware(request: NextRequest) { return NextResponse.redirect(new URL('/login', request.url)) }
export const middleware = (req) => NextResponse.next()
export let middleware = async (req) => NextResponse.rewrite(new URL('/foo', req.url))
export default function middleware(request) { return NextResponse.next() }
export default async function (req) { return NextResponse.next() }
export function middleware(req) { return NextResponse.next() }
export const config = { matcher: ['/((?!api|_next/static|_next/image|favicon.ico).*)'] }
export default function middleware(req) { return NextResponse.next() }
export const config = { matcher: '/dashboard/:path*' }