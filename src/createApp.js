'use strict';

const express = require('express');
const rateLimit = require('express-rate-limit');
const path = require('node:path');
const { healthRouter } = require('./routes/health');
const { findingsRouter } = require('./routes/findings');
const { eventbridgeRouter } = require('./webhooks/eventbridge');

const ROOT = path.join(__dirname, '..');

/**
 * Express app factory. Dependencies are injected so tests can pass fakes.
 * Route order matters: /health is first and has no dependencies.
 */
function createApp({ store, scanner, config, logger }) {
  const app = express();
  app.disable('x-powered-by');
  // One proxy hop (the ALB): use the real client IP, which it appends to X-Forwarded-For
  app.set('trust proxy', 1);

  app.use((req, res, next) => {
    res.set('X-Content-Type-Options', 'nosniff');
    res.set('X-Frame-Options', 'DENY');
    res.set('Referrer-Policy', 'no-referrer');
    // Dashboard script and styles are served from this origin only
    res.set(
      'Content-Security-Policy',
      "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; frame-ancestors 'none'",
    );
    next();
  });

  // Registered before the limiter so load balancer health checks are never throttled
  app.use(healthRouter());

  // Per-client limit for everything else (counts are in memory; the service runs one task)
  app.use(
    rateLimit({
      windowMs: 60 * 1000,
      limit: config.rateLimitPerMinute,
      standardHeaders: 'draft-7',
      legacyHeaders: false,
      message: { error: 'too many requests' },
    }),
  );

  // One structured line per API request (never headers, so tokens stay out of logs)
  app.use('/api', (req, res, next) => {
    const start = Date.now();
    res.on('finish', () => {
      logger.info(
        { method: req.method, path: req.path, status: res.statusCode, ms: Date.now() - start },
        'api request',
      );
    });
    next();
  });

  app.use(findingsRouter({ store, scanner, config, logger }));
  app.use(eventbridgeRouter({ scanner, config, logger }));

  app.use(express.static(path.join(ROOT, 'public')));
  app.get('/', (req, res) => {
    res.sendFile(path.join(ROOT, 'views', 'index.html'));
  });

  // JSON 404 for unknown API paths, JSON 500 for anything unexpected
  app.use('/api', (req, res) => res.status(404).json({ error: 'not found' }));
  // eslint-disable-next-line no-unused-vars
  app.use((err, req, res, next) => {
    logger.error({ err: err.message }, 'unhandled error');
    const status = err.status || err.statusCode || 500;
    res.status(status).json({ error: status === 500 ? 'internal error' : err.message });
  });

  return app;
}

module.exports = { createApp };
