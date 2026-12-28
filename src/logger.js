'use strict';

const pino = require('pino');

/**
 * Structured JSON logger. One JSON object per line is what CloudWatch Logs
 * (and Logs Insights) parse best. Secrets are redacted by path.
 */
function createLogger(level = 'info') {
  return pino({
    level,
    base: { service: 'compliance-auditor' },
    timestamp: pino.stdTimeFunctions.isoTime,
    formatters: { level: (label) => ({ level: label }) },
    redact: {
      paths: [
        'req.headers.authorization',
        'req.headers["x-webhook-secret"]',
        '*.apiToken',
        '*.webhookSecret',
        '*.notifyUrl',
      ],
      censor: '[redacted]',
    },
  });
}

module.exports = { createLogger };
