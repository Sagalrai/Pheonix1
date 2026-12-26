import importedAgent from 'phoenix-agent';

const agent = importedAgent.default || importedAgent;
const ACTIVITY_TYPES = new Set([
  'product_view',
  'cart_add',
  'cart_remove',
  'checkout_view',
  'checkout',
  'login_success',
  'login_failure',
  'admin_login',
  'admin_action',
  'security_event',
  'application_error',
]);
const ACTIVITY_MESSAGES = {
  product_view: 'Product details viewed',
  cart_add: 'Product added to cart',
  cart_remove: 'Cart item removed',
  checkout_view: 'Checkout viewed',
  checkout: 'Checkout submitted',
  login_success: 'Customer login succeeded',
  login_failure: 'Customer login failed',
  admin_login: 'Admin login attempt',
  admin_action: 'Admin action completed',
  security_event: 'Restricted admin access attempt',
  application_error: 'Application operation failed',
};
const ADMIN_ACTIONS = {
  saveProduct: 'save product',
  deleteProduct: 'delete product',
  deleteUser: 'delete user',
  orderStatus: 'change order status',
  settings: 'update store settings',
};

function safePath(url) {
  let pathname;
  try {
    pathname = new URL(url, 'http://localhost').pathname;
  } catch {
    pathname = '/';
  }
  const segments = pathname.split('/');
  return segments.map((segment, index) => {
    const previous = segments[index - 1]?.toLowerCase();
    if (['token', 'password', 'secret', 'key', 'credential'].includes(previous)) {
      return '[redacted]';
    }
    return segment
      .replace(/phx_[A-Za-z0-9_-]+/gi, '[redacted]')
      .replace(/eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/g, '[redacted]')
      .replace(/\b[a-f0-9]{64}\b/gi, '[redacted]');
  }).join('/') || '/';
}

export function requestEvent({ method, url, status, durationMs, demo = false }) {
  const path = safePath(url);
  const normalizedMethod = /^[A-Z]{3,10}$/.test(method) ? method : 'OTHER';
  const parsedUrl = new URL(url, 'http://localhost');
  const pathname = safePath(parsedUrl.pathname);
  const eventType = demo
    ? 'demo_activity'
    : normalizedMethod === 'GET' && pathname === '/'
      ? 'page_visit'
      : normalizedMethod === 'GET' && pathname === '/api/store/catalog' && Boolean(parsedUrl.searchParams.get('q')?.trim())
        ? 'product_search'
        : pathname.startsWith('/api/')
          ? 'api_request'
          : 'http_request';
  const category = status >= 500
    ? 'server_error'
    : status === 401 || status === 403
      ? 'authentication_failure'
      : status >= 400 ? 'api_error' : 'application_log';
  const severity = status >= 500 ? 'high' : status >= 400 ? 'medium' : 'info';
  const duration = Math.max(0, Math.round(durationMs));
  const label = demo ? '[DEMO] ' : '';
  return {
    event_type: eventType,
    category,
    severity,
    source: 'Phoenix Test Website',
    message: `${label}HTTP ${normalizedMethod} ${path} returned ${status} in ${duration} ms`,
    details: JSON.stringify({
      method: normalizedMethod,
      path,
      status,
      duration_ms: duration,
      ...(demo ? { demo: true } : {}),
    }),
  };
}

export function activityEvent(eventType, { method = 'POST', url, status = 202, action }) {
  if (!ACTIVITY_TYPES.has(eventType)) return null;
  const path = safePath(url);
  const normalizedMethod = /^[A-Z]{3,10}$/.test(method) ? method : 'OTHER';
  const operation = eventType === 'admin_action' ? ADMIN_ACTIONS[action] : undefined;
  const category = eventType === 'security_event'
    ? 'security'
    : eventType === 'login_failure' || (eventType === 'admin_login' && status >= 400)
      ? 'authentication_failure'
      : status >= 500 ? 'server_error' : status >= 400 ? 'api_error' : 'application_log';
  return {
    event_type: eventType,
    category,
    severity: status >= 500 ? 'high' : status >= 400 ? 'medium' : 'info',
    source: 'Phoenix Test Website',
    message: operation ? `Admin action completed: ${operation}` : ACTIVITY_MESSAGES[eventType],
    details: JSON.stringify({
      method: normalizedMethod,
      path,
      status,
      ...(operation ? { action } : {}),
    }),
  };
}

export function reportActivity(eventType, request) {
  const event = activityEvent(eventType, request);
  return event ? agent.reportRuntime(event) : false;
}

export function applicationErrorEvent({ method, url, routeType }) {
  const path = safePath(url);
  const normalizedMethod = /^[A-Z]{3,10}$/.test(method) ? method : 'OTHER';
  return {
    event_type: 'application_error',
    category: 'server_error',
    severity: 'high',
    source: 'Phoenix Test Website',
    message: `Application error while handling ${normalizedMethod} ${path}`,
    details: JSON.stringify({ method: normalizedMethod, path, status: 500, route_type: routeType }),
  };
}
