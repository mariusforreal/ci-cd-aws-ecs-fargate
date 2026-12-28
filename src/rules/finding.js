'use strict';

const crypto = require('node:crypto');

const SEVERITY = Object.freeze({ LOW: 'LOW', MEDIUM: 'MEDIUM', HIGH: 'HIGH', CRITICAL: 'CRITICAL' });
const SEVERITY_RANK = Object.freeze({ LOW: 1, MEDIUM: 2, HIGH: 3, CRITICAL: 4 });

// PASS/FAIL are compliance results. ERROR means the check could not run
// (for example AccessDenied) and must never be read as a PASS.
const STATUS = Object.freeze({ PASS: 'PASS', FAIL: 'FAIL', ERROR: 'ERROR' });

/**
 * Build a standardized finding:
 * { ruleId, complianceFramework[], severity, resourceId, resourceType, status,
 *   description, remediationHint, timestamp } plus region and fingerprint.
 * The fingerprint is stable per rule+resource+region, so the store can tell
 * a new finding from one it has already seen.
 */
function createFinding(input) {
  const required = ['ruleId', 'severity', 'resourceId', 'resourceType', 'status', 'description'];
  for (const key of required) {
    if (!input[key]) throw new Error(`finding is missing "${key}"`);
  }
  if (!SEVERITY[input.severity]) throw new Error(`invalid severity "${input.severity}"`);
  if (!STATUS[input.status]) throw new Error(`invalid status "${input.status}"`);

  const region = input.region || 'global';
  const fingerprint = crypto
    .createHash('sha256')
    .update([input.ruleId, region, input.resourceType, input.resourceId].join('|'))
    .digest('hex')
    .slice(0, 16);

  return {
    ruleId: input.ruleId,
    complianceFramework: input.complianceFramework || [],
    severity: input.severity,
    resourceId: input.resourceId,
    resourceType: input.resourceType,
    status: input.status,
    description: input.description,
    remediationHint: input.remediationHint || '',
    timestamp: input.timestamp || new Date().toISOString(),
    region,
    fingerprint,
  };
}

module.exports = { createFinding, SEVERITY, SEVERITY_RANK, STATUS };
