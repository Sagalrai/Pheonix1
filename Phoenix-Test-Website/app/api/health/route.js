export const runtime = 'nodejs';

export function GET() {
  return Response.json({
    status: 'ok',
    service: 'phoenix-demo-store',
  });
}
