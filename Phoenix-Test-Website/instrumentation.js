export async function onRequestError(error, request, context) {
  if (process.env.NEXT_RUNTIME !== 'nodejs') return;
  const [{ applicationErrorEvent }, imported] = await Promise.all([
    import('./lib/monitoring.mjs'),
    import('phoenix-agent'),
  ]);
  const agent = imported.default || imported;
  const event = applicationErrorEvent({
    method: request.method || 'GET',
    url: request.path || '/',
    routeType: context.routeType,
  });
  agent.reportRuntime(event);
}
