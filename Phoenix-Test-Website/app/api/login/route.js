import { db, hash } from '../../../lib/db.mjs';
import { startSession, record } from '../../../lib/session.mjs';
import { login } from '../../../lib/auth.mjs';
import { reportActivity } from '../../../lib/monitoring.mjs';

export const runtime = 'nodejs';

async function handler(req) {
  const { username, password } = await req.json().catch(() => ({}));
  if (typeof username !== 'string' || typeof password !== 'string' || username.length > 200 || password.length > 200)
    return Response.json({ error: 'Invalid input' }, { status: 400 });
  try {
    const user = login(db, username, hash(password));
    const status = user ? 200 : 401;
    record('login', username, status);
    reportActivity(user ? 'login_success' : 'login_failure', {
      method: 'POST',
      url: '/api/login',
      status,
    });
    return user ? Response.json({ user }, { headers: startSession(user.id, false) }) : Response.json({ error: 'Wrong credentials' }, { status });
  } catch {
    reportActivity('application_error', {
      method: 'POST',
      url: '/api/login',
      status: 500,
    });
    return Response.json({ error: 'Server error' }, { status: 500 });
  }
}
export const POST = handler;
