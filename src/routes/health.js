'use strict';

const express = require('express');

/**
 * Liveness only. It must never call AWS or depend on the scanner, so the
 * ALB target group and ECS health checks stay green even if AWS is down.
 */
function healthRouter() {
  const router = express.Router();
  router.get('/health', (req, res) => {
    res.status(200).json({ status: 'ok' });
  });
  return router;
}

module.exports = { healthRouter };
