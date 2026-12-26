import { reportActivity } from '../../../lib/monitoring.mjs';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';

const ACTIVITY_TYPES = new Set([
  'product_view',
  'cart_add',
  'cart_remove',
  'checkout_view',
]);

export async function POST(request) {
  const origin = request.headers.get('origin');
  if (origin && new URL(origin).host !== request.headers.get('host')) {
    return Response.json({ error: 'Bad origin' }, { status: 403 });
  }
  const body = await request.json().catch(() => null);
  if (!ACTIVITY_TYPES.has(body?.event_type)) {
    return Response.json({ error: 'Unsupported activity' }, { status: 400 });
  }
  const accepted = reportActivity(body.event_type, {
    method: 'POST',
    url: '/api/activity',
    status: 202,
  });
  if (!accepted) {
    return Response.json({ error: 'Phoenix event queue is full' }, { status: 503 });
  }
  return Response.json({ accepted: true }, { status: 202 });
}
