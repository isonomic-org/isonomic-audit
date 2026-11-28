export async function POST(req) { /* webhook */ return ok(); }
export const handler = async (req) => { /* webhook */ };
// webhook route
export function POST(req) { return ok(); }
export async function webhookHandler(req) { return ok(); }
export const webhookRoute = (req) => process(req);