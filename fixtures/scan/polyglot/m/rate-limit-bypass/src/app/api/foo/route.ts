// login handler
export const POST = async (req) => signIn(req);
// password reset
export async function POST(req) { return resetPassword(req); }
// billing charge
export default async function (req, res) { charge(req); }
// delete account
export const DELETE = (req) => removeUser(req);
// data export
export default async function handler(req, res) { exportData(); }
// generate token
export const POST = async (req) => createToken(req);
// invite member
export default function handler(req, res) { invite(req); }