"use server";
export async function createUser(name: string) { return { name } }
'use server'
export function deleteAccount(id) { return { id } }
"use server";
export const updateProfile = async (data) => ({ ok: true })
'use server'
export let fetchData = (q) => q
export async function doThing(x) {
  "use server";
  return x
}
export const archiveItem = async (id) => {
  'use server'
  return id
}
"use server";
export async function getList() {
  return []
}
export function helper() {}