export async function GET() {
  return Response.json({ notes: [{ id: "n1", title: "Launch plan" }] });
}
