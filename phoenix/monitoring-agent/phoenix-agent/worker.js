const agent = require('./index.js');
agent.start();

const keepAlive = setInterval(() => {}, 60000);

function shutdown() {
  clearInterval(keepAlive);
  agent.stop();
}

process.once('SIGINT', shutdown);
process.once('SIGTERM', shutdown);
