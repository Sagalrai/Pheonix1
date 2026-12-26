const { createServer } = require('node:http');
const next = require('next');
const agentModule = require('phoenix-agent');

const agent = agentModule.default || agentModule;
const port = Number(process.env.PORT) || 3002;
const hostname = process.env.HOST || '127.0.0.1';
const development = process.env.NODE_ENV !== 'production';
const app = next({ dev: development, hostname, port });
const handle = app.getRequestHandler();

app.prepare().then(async () => {
  const [{ requestEvent, applicationErrorEvent }, { isDemoRequest }] = await Promise.all([
    import('./lib/monitoring.mjs'),
    import('./lib/demo.mjs'),
  ]);
  const server = createServer((request, response) => {
    const startedAt = process.hrtime.bigint();
    const path = request.url || '/';
    const isApplicationRequest = !path.startsWith('/_next/')
      && path !== '/favicon.ico'
      && path !== '/robots.txt';
    const demo = isApplicationRequest && isDemoRequest(request);
    let responseFinished = false;

    response.once('finish', () => {
      responseFinished = true;
      if (!isApplicationRequest) return;
      const durationMs = Number(process.hrtime.bigint() - startedAt) / 1e6;
      agent.reportRuntime(requestEvent({
        method: request.method || 'GET',
        url: path,
        status: response.statusCode,
        durationMs,
        demo,
      }));
    });

    response.once('close', () => {
      if (!responseFinished && isApplicationRequest) {
        agent.reportRuntime(requestEvent({
          method: request.method || 'GET',
          url: path,
          status: 499,
          durationMs: Number(process.hrtime.bigint() - startedAt) / 1e6,
          demo,
        }));
      }
    });

    Promise.resolve().then(() => handle(request, response)).catch(() => {
      agent.reportRuntime(applicationErrorEvent({
        method: request.method || 'GET',
        url: path,
        routeType: 'server',
      }));
      if (!response.headersSent) {
        response.statusCode = 500;
        response.end('Internal Server Error');
      } else {
        response.destroy();
      }
    });
  });

  agent.start();
  server.listen(port, hostname, () => {
    console.log(`Phoenix Test Website listening on http://${hostname}:${port}`);
  });
  server.once('close', agent.stop);

  const shutdown = () => {
    server.close();
  };
  process.once('SIGINT', shutdown);
  process.once('SIGTERM', shutdown);
}).catch(() => {
  console.error('Phoenix Test Website failed to start.');
  process.exitCode = 1;
});
