'use strict';

const s3 = require('./s3EncryptionAndPublicAccess');
const securityGroups = require('./openSecurityGroups');
const iam = require('./overlyPermissiveIam');

/**
 * Rule registry. To add a rule, create a module in this folder that exports
 * { id, description, frameworks, triggers, run(ctx, target) } and add it below.
 * `global: true` runs the rule once per sweep instead of once per region.
 */
const RULES = [s3, securityGroups, iam];

function validateRule(rule) {
  for (const key of ['id', 'description']) {
    if (typeof rule[key] !== 'string' || !rule[key]) throw new Error(`rule is missing "${key}"`);
  }
  if (typeof rule.run !== 'function') throw new Error(`rule ${rule.id} has no run()`);
  if (!Array.isArray(rule.triggers)) throw new Error(`rule ${rule.id} needs a triggers array`);
  return rule;
}

function loadRules(rules = RULES) {
  const seen = new Set();
  return rules.map((rule) => {
    validateRule(rule);
    if (seen.has(rule.id)) throw new Error(`duplicate rule id ${rule.id}`);
    seen.add(rule.id);
    return rule;
  });
}

module.exports = { loadRules };
