import { randomBytes } from 'node:crypto';

let timer = null;
let demoKey = '';
let nextActivity = 0;

function websiteOrigin() {
  const port = Number(process.env.PORT) || 3002;
  return `http://127.0.0.1:${port}`;
}

async function generateActivity(key) {
  const endpoint = nextActivity++ % 3 === 1
    ? '/api/store/orders'
    : `/api/store/catalog?q=${nextActivity % 2 ? 'trail' : 'mug'}`;
  try {
    await fetch(`${websiteOrigin()}${endpoint}`, {
      headers: { 'x-phoenix-demo-key': key },
      signal: AbortSignal.timeout(5000),
    });
  } catch {
    console.warn('Phoenix demo activity could not reach the local website.');
  }
}

export function startDemoActivity() {
  if (timer) return true;
  demoKey = randomBytes(32).toString('hex');
  nextActivity = 0;
  void generateActivity(demoKey);
  timer = setInterval(() => void generateActivity(demoKey), 5000);
  if (timer.unref) timer.unref();
  return true;
}

export function stopDemoActivity() {
  if (timer) clearInterval(timer);
  timer = null;
  demoKey = '';
  return false;
}

export function demoActivityStatus() {
  return Boolean(timer);
}

export function isDemoRequest(request) {
  const header = request.headers['x-phoenix-demo-key'];
  return Boolean(timer && demoKey && header === demoKey);
}
