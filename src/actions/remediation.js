'use strict';

const { PutBucketEncryptionCommand } = require('@aws-sdk/client-s3');

/**
 * Safe auto-remediation. Opt-in via AUTO_REMEDIATE=true; otherwise every
 * action is logged as a dry run and nothing is changed.
 *
 * Only low-risk, reversible fixes belong here. Enabling default SSE-S3 on a
 * bucket does not affect existing objects or break readers.
 * Public Access Block and security group changes can break workloads, so
 * they stay manual.
 */
const HANDLERS = {
  'S3-ENC-001': async (finding, { clients }) => {
    // Only fix the "no encryption" case; leave the REQUIRE_KMS case to a human
    if (!/no default encryption/.test(finding.description)) return null;
    await clients.s3(finding.region).send(
      new PutBucketEncryptionCommand({
        Bucket: finding.resourceId,
        ServerSideEncryptionConfiguration: {
          Rules: [{ ApplyServerSideEncryptionByDefault: { SSEAlgorithm: 'AES256' } }],
        },
      }),
    );
    return 'Enabled default SSE-S3 (AES256) encryption';
  },
};

function createRemediator({ config, logger, clients }) {
  return {
    supports(finding) {
      return finding.status === 'FAIL' && Boolean(HANDLERS[finding.ruleId]);
    },

    /** Never throws. Returns a list of { fingerprint, ruleId, resourceId, outcome, detail }. */
    async remediate(findings) {
      const results = [];
      for (const f of findings.filter((x) => this.supports(x))) {
        const entry = { fingerprint: f.fingerprint, ruleId: f.ruleId, resourceId: f.resourceId };

        if (!config.autoRemediate) {
          logger.info({ ...entry, action: 'remediate', dryRun: true }, 'dry run: would remediate (AUTO_REMEDIATE=false)');
          results.push({ ...entry, outcome: 'dry-run' });
          continue;
        }

        try {
          const detail = await HANDLERS[f.ruleId](f, { clients });
          if (detail === null) {
            results.push({ ...entry, outcome: 'skipped' });
            continue;
          }
          logger.info({ ...entry, action: 'remediate', dryRun: false, detail }, 'remediation applied');
          results.push({ ...entry, outcome: 'applied', detail });
        } catch (err) {
          logger.error({ ...entry, err: err.message }, 'remediation failed');
          results.push({ ...entry, outcome: 'failed', detail: err.name });
        }
      }
      return results;
    },
  };
}

module.exports = { createRemediator };
