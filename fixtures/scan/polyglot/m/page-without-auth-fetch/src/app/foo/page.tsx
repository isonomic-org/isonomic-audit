export default async function Page({ params }) {
  const data = await fetch('/api/orders/' + params.id);
  return null
}
export default async function Page({ params }) {
  const r = await fetchApi('/users/' + params.userId);
  return null
}
export default async function Page({ params }) {
  const session = await getServerSession();
  const r = await fetch('/api/x/' + params.id);
  return null
}
export default async function Page({ params }) {
  const session = await auth();
  const data = await fetch('/api/items/' + params.id);
  return null
}
export default async function Page({ params }) {
  await requireAuth();
  const r = await fetch('/api/orgs/' + params.orgId);
  return null
}