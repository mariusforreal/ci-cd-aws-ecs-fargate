'use strict';

const crypto = require('node:crypto');

/**
 * Constant-time comparison of two secrets. Differing lengths return false
 * early, which reveals only the length; the tokens here are fixed-length
 * random values, so that is not useful to an attacker.
 */
function safeEqual(a, b) {
  const ba = Buffer.from(String(a));
  const bb = Buffer.from(String(b));
  if (ba.length !== bb.length) return false;
  return crypto.timingSafeEqual(ba, bb);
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
