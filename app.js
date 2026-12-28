'use strict';

require('dotenv').config();

const { loadConfig } = require('./src/config');
const { createLogger } = require('./src/logger');
const { createClients } = require('./src/aws/clients');
const { loadRules } = require('./src/rules');
const { FindingsStore } = require('./src/scanner/store');
const { createScanner } = require('./src/scanner/scanner');
const { createScheduler } = require('./src/scanner/scheduler');
const { createNotifier } = require('./src/actions/notifier');
const { createRemediator } = require('./src/actions/remediation');
const { createApp } = require('./src/createApp');

/**
 * Wire everything together. Exported so tests can build the app with fake
 * clients and a config of their own.
 */
function build(overrides = {}) {
  const config = overrides.config || loadConfig();
  const logger = overrides.logger || createLogger(config.logLevel);
  const clients = overrides.clients || createClients();
  const store = new FindingsStore();
  const rules = loadRules(overrides.rules);
  const notifier = createNotifier({ config, logger });
  const remediator = createRemediator({ config, logger, clients });
  const scanner = createScanner({ rules, clients, config, store, notifier, remediator, logger });
  const scheduler = createScheduler({ scanner, config, logger });
  const app = createApp({ store, scanner, config, logger });
  return { app, config, logger, store, scanner, scheduler };
}

function main() {
  const { app, config, logger, scheduler } = build();

  if (!config.apiToken) {
    logger.warn('API_TOKEN is not set: /api/findings and /api/scan will return 503');
  }
  logger.info({ autoRemediate: config.autoRemediate, regions: config.scanRegions }, 'starting');

  const server = app.listen(config.port, '0.0.0.0', () => {
    logger.info({ port: config.port }, 'server listening');
    // Start scanning only after the port is open so /health is green first
    scheduler.start();
  });

  // Graceful shutdown so ECS deployments do not drop requests
  const shutdown = (signal) => {
    logger.info({ signal }, 'shutting down');
    scheduler.stop();
    server.close(() => process.exit(0));
    setTimeout(() => process.exit(1), 10000).unref();
  };
  process.on('SIGTERM', () => shutdown('SIGTERM'));
  process.on('SIGINT', () => shutdown('SIGINT'));
}

if (require.main === module) {
  main();
}

module.exports = { build };


