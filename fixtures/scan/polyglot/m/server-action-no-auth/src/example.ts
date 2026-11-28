"use server";
export async function createUser(name: string) { return { name } }
'use server'
export function deleteAccount(id) { return id }
export async function doThing(x) {
  "use server";
  return x
}
"use server";
export async function fetchSecret() {
  return { secret: 'no auth call' }
}
"use server";
export async function getProfile(id) {
  const session = await getSession();
  return { id, session }
}
"use server";
export async function adminWipe() {
  await requireAuth();
  return { ok: true }
}