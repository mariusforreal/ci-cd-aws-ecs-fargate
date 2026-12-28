'use strict';

const crypto = require('node:crypto');

/** Constant-time string comparison that does not leak length via timing. */
function safeEqual(a, b) {
  const ha = crypto.createHash('sha256').update(String(a)).digest();
  const hb = crypto.createHash('sha256').update(String(b)).digest();
  return crypto.timingSafeEqual(ha, hb);
}

/**
 * Bearer-token middleware. If no token is configured the API is closed
 * (503), never open: a missing secret must not mean no authentication.
 */
function requireBearer(token) {
  return (req, res, next) => {
    if (!token) return res.status(503).json({ error: 'API_TOKEN is not configured' });
    const header = req.get('authorization') || '';
    const match = /^Bearer (.+)$/.exec(header);
    if (!match || !safeEqual(match[1], token)) {
      res.set('WWW-Authenticate', 'Bearer');
      return res.status(401).json({ error: 'unauthorized' });
    }
    return next();
  };
}

module.exports = { requireBearer, safeEqual };
