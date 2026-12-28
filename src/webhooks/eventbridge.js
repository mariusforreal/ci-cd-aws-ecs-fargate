'use strict';

const express = require('express');
const { safeEqual } = require('../routes/auth');

/** Pull bucket names and group IDs out of a CloudTrail-via-EventBridge event. */
function extractResourceIds(detail) {
  const p = (detail && detail.requestParameters) || {};
  const ids = [];
  if (p.bucketName) ids.push(p.bucketName);
  if (p.groupId) ids.push(p.groupId);
  if (typeof p.policyArn === 'string') ids.push(p.policyArn);
  return ids;
}

/**
 * POST /api/webhooks/eventbridge
 * Authenticated with a shared secret in the X-Webhook-Secret header. Disabled
 * (503) when WEBHOOK_SHARED_SECRET is unset. Replies 202 immediately and runs
 * the targeted check in the background.
 *
 * Note: EventBridge API destinations require HTTPS, so live delivery needs a
 * TLS endpoint in front of this service.
 */
function eventbridgeRouter({ scanner, config, logger }) {
  const router = express.Router();

  router.post('/api/webhooks/eventbridge', express.json({ limit: '256kb' }), (req, res) => {
    if (!config.webhookSecret) return res.status(503).json({ error: 'webhook is not configured' });

    const provided = req.get('x-webhook-secret') || '';
    if (!safeEqual(provided, config.webhookSecret)) {
      logger.warn({ ip: req.ip }, 'webhook rejected: bad secret');
      return res.status(401).json({ error: 'unauthorized' });
    }

    const event = req.body || {};
    const detail = event.detail || {};
    const eventName = detail.eventName;
    if (!eventName || typeof eventName !== 'string') {
      return res.status(400).json({ error: 'missing detail.eventName' });
    }

    const region = event.region || detail.awsRegion;
    const resourceIds = extractResourceIds(detail);
    scanner
      .scanForEvent({ eventName, region, resourceIds })
      .catch((err) => logger.error({ err: err.message, eventName }, 'event scan failed'));

    return res.status(202).json({ status: 'accepted', eventName });
  });

  return router;
}

module.exports = { eventbridgeRouter, extractResourceIds };
