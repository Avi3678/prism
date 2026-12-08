export async function POST(request: Request) {
  await request.json().catch(() => ({}));
  return Response.json({ error: "bad login" }, { status: 401 });
}
