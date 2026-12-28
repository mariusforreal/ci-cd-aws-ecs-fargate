'use strict';

const SEVERITIES = ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'];

function bool(env, name, fallback) {
  const raw = env[name];
  if (raw === undefined || raw === '') return fallback;
  const v = String(raw).trim().toLowerCase();
  if (v === 'true') return true;
  if (v === 'false') return false;
  throw new Error(`${name} must be "true" or "false", got "${raw}"`);
}

function list(env, name, fallback) {
  const raw = env[name];
  if (!raw || !raw.trim()) return fallback;
  return raw.split(',').map((s) => s.trim()).filter(Boolean);
}

function oneOf(env, name, allowed, fallback) {
  const raw = (env[name] || '').trim();
  if (!raw) return fallback;
  const v = raw.toUpperCase();
  if (!allowed.map((a) => a.toUpperCase()).includes(v)) {
    throw new Error(`${name} must be one of ${allowed.join(', ')}, got "${raw}"`);
  }
  return v;
}

/**
 * Parse and validate environment variables. Throws on invalid values so a
 * bad deployment fails fast instead of running half-configured.
 */
function loadConfig(env = process.env) {
  const port = Number(env.PORT || 3000);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error(`PORT must be 1-65535, got "${env.PORT}"`);
  }

  const rateLimitPerMinute = Number(env.RATE_LIMIT_PER_MINUTE || 300);
  if (!Number.isInteger(rateLimitPerMinute) || rateLimitPerMinute < 1) {
    throw new Error(`RATE_LIMIT_PER_MINUTE must be a positive integer, got "${env.RATE_LIMIT_PER_MINUTE}"`);
  }

  const region = env.AWS_REGION || env.AWS_DEFAULT_REGION || 'us-east-2';

  return {
    port,
    nodeEnv: env.NODE_ENV || 'development',
    logLevel: env.LOG_LEVEL || 'info',
    rateLimitPerMinute,
    awsRegion: region,
    scanRegions: list(env, 'SCAN_REGIONS', [region]),
    scanIntervalCron: (env.SCAN_INTERVAL_CRON || '0 * * * *').trim(),
    scanOnStart: bool(env, 'SCAN_ON_START', true),
    schedulerEnabled: bool(env, 'SCHEDULER_ENABLED', true),
    autoRemediate: bool(env, 'AUTO_REMEDIATE', false),
    requireKms: bool(env, 'REQUIRE_KMS', false),
    apiToken: env.API_TOKEN || '',
    webhookSecret: env.WEBHOOK_SHARED_SECRET || '',
    // Anything that is not an https URL (for example the placeholder "none") disables alerts
    notifyUrl: /^https:\/\//i.test((env.NOTIFY_WEBHOOK_URL || '').trim()) ? env.NOTIFY_WEBHOOK_URL.trim() : '',
    notifyFormat: oneOf(env, 'NOTIFY_FORMAT', ['slack', 'teams'], 'SLACK'),
    notifyMinSeverity: oneOf(env, 'NOTIFY_MIN_SEVERITY', SEVERITIES, 'HIGH'),
  };
}

module.exports = { loadConfig, SEVERITIES };
