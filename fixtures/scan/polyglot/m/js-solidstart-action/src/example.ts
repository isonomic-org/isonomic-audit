export const updateUser = action(async (form: FormData) => {})
const getUsers = cache(async (id: string) => {}, "users")
const search = query(async (q: string) => {}, "search")
return"use server";
x'use server';
const create = action$(async (data) => { return data })
const me = server$(async () => ({ id: 1 }))