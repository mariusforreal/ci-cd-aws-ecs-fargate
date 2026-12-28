'use strict';

const cron = require('node-cron');

/**
 * Schedules full sweeps with SCAN_INTERVAL_CRON. An invalid expression throws
 * at startup so a typo is caught on deploy, not silently ignored.
 */
function createScheduler({ scanner, config, logger }) {
  let task = null;

  return {
    start() {
      if (!config.schedulerEnabled) {
        logger.info('scheduler disabled (SCHEDULER_ENABLED=false)');
        return;
      }
      if (!cron.validate(config.scanIntervalCron)) {
        throw new Error(`SCAN_INTERVAL_CRON is not a valid cron expression: "${config.scanIntervalCron}"`);
      }
      task = cron.schedule(config.scanIntervalCron, () => {
        scanner.scan('scheduled').catch((err) => logger.error({ err: err.message }, 'scheduled scan failed'));
      });
      logger.info({ cron: config.scanIntervalCron }, 'scheduler started');

      if (config.scanOnStart) {
        // Defer so the HTTP server is listening (and /health is green) first
        setImmediate(() => {
          scanner.scan('startup').catch((err) => logger.error({ err: err.message }, 'startup scan failed'));
        });
      }
    },

    stop() {
      if (task) task.stop();
    },
  };
}

module.exports = { createScheduler };
