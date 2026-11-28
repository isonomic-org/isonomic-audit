"use server";
export async function createPost(title: string) { return { title } }
'use server'
export function deleteRecord(id) { return id }
"use server";
export const updateUser = async (data) => ({ ok: true })
'use server'
export let saveDraft = (input) => input
export async function archiveItem(id) {
  "use server";
  return id
}
export const submitForm = async (data) => {
  'use server'
  return data
}