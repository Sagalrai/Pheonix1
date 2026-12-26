import { current } from '../../../lib/session.mjs';
import {
  demoActivityStatus,
  startDemoActivity,
  stopDemoActivity,
} from '../../../lib/demo.mjs';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';

function authorize(request) {
  const user = current(request);
  return user?.admin && user.role === 'admin';
}

export async function GET(request) {
  if (!authorize(request)) return Response.json({ error: 'Admin only' }, { status: 403 });
  return Response.json({ active: demoActivityStatus() });
}

export async function POST(request) {
  if (!authorize(request)) return Response.json({ error: 'Admin only' }, { status: 403 });
  const body = await request.json().catch(() => ({}));
  if (body.action === 'start') startDemoActivity();
  else if (body.action === 'stop') stopDemoActivity();
  else return Response.json({ error: 'Choose start or stop' }, { status: 400 });
  return Response.json({ active: demoActivityStatus() });
}
