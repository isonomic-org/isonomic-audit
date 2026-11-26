export default async function Page({ searchParams }) {
  const id = searchParams.get('id');
  const data = await fetch('/api/x?id=' + id);
  return null
}
export default async function Page({ params }) {
  const r = await fetch('/api/users/' + params.id);
  return null
}
export default async function Page({ searchParams }) {
  const q = searchParams['q'];
  const data = await fetchApi('/search?q=' + q);
  return null
}
export async function getServerSideProps(ctx) {
  const data = await fetch('/api/foo?id=' + ctx.query.id);
  return { props: { data, query: ctx.params.id } }
}
export async function getStaticProps(ctx) {
  const data = await fetch('/api/items/' + ctx.params.slug);
  return { props: { data } }
}