'use strict';

const express = require('express');
const { requireBearer } = require('./auth');

/**
 * Protected API. GET /api/findings lists findings; POST /api/scan starts a
 * full sweep (202) or reports one is already running (409).
 */
function findingsRouter({ store, scanner, config, logger }) {
  const router = express.Router();
  const auth = requireBearer(config.apiToken);

  router.get('/api/findings', auth, (req, res) => {
    const status = req.query.status ? String(req.query.status).toUpperCase() : null;
    const severity = req.query.severity ? String(req.query.severity).toUpperCase() : null;

    let items = status === 'ALL' ? store.all() : store.active();
    if (status && !['ALL', 'FAIL'].includes(status)) {
      items = store.all().filter((f) => f.status === status);
    }
    if (severity) items = items.filter((f) => f.severity === severity);

    res.json({ summary: store.summary(), scanning: scanner.isRunning(), findings: items });
  });

  router.post('/api/scan', auth, (req, res) => {
    if (scanner.isRunning()) return res.status(409).json({ error: 'a scan is already running' });
    scanner.scan('manual').catch((err) => logger.error({ err: err.message }, 'manual scan failed'));
    return res.status(202).json({ status: 'started' });
  });

  return router;
}

module.exports = { findingsRouter };
