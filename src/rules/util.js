'use strict';

const { createFinding, SEVERITY, STATUS } = require('./finding');

/** Error name from an AWS SDK v3 error. */
function errName(err) {
  return (err && (err.name || err.Code || err.code)) || 'UnknownError';
}

/** True for AccessDenied-style errors (IAM, SCP or bucket policy). */
function isAccessDenied(err) {
  return ['AccessDenied', 'AccessDeniedException', 'UnauthorizedOperation', 'Forbidden'].includes(errName(err));
}

/**
 * A check that could not run. Status ERROR is never counted as compliant.
 */
function errorFinding(rule, resourceId, resourceType, err, region) {
  return createFinding({
    ruleId: rule.id,
    complianceFramework: rule.frameworks,
    severity: SEVERITY.MEDIUM,
    resourceId,
    resourceType,
    status: STATUS.ERROR,
    region,
    description: `Could not evaluate ${rule.id} for ${resourceId}: ${errName(err)}`,
    remediationHint: isAccessDenied(err)
      ? 'Grant the task role the read permission this rule needs, or check for an SCP deny.'
      : 'Check the service logs; the call failed unexpectedly.',
  });
}

/** Run fn over items with at most `limit` in flight, keeping input order. */
async function mapLimit(items, limit, fn) {
  const results = new Array(items.length);
  let next = 0;
  async function worker() {
    while (next < items.length) {
      const i = next++;
      results[i] = await fn(items[i], i);
    }
  }
  await Promise.all(Array.from({ length: Math.min(limit, items.length) }, worker));
  return results;
}

module.exports = { errName, isAccessDenied, errorFinding, mapLimit };
