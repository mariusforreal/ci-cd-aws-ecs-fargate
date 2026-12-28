'use strict';

const {
  ListBucketsCommand,
  GetBucketEncryptionCommand,
  GetPublicAccessBlockCommand,
} = require('@aws-sdk/client-s3');
const { createFinding, SEVERITY, STATUS } = require('./finding');
const { errName, errorFinding, mapLimit } = require('./util');

const ENC_ID = 'S3-ENC-001';
const PAB_ID = 'S3-PAB-001';

// CIS control IDs are from CIS AWS Foundations v3.0.0; verify against your version.
const ENC_FRAMEWORKS = ['CIS-AWS-3.0:2.1.1', 'NIST-800-53:SC-28', 'SOC2:CC6.1'];
const PAB_FRAMEWORKS = ['CIS-AWS-3.0:2.1.4', 'NIST-800-53:AC-3', 'SOC2:CC6.6'];

const rule = {
  id: 'S3-SECURITY',
  description: 'S3 buckets must have default encryption and a full Public Access Block',
  frameworks: [...ENC_FRAMEWORKS, ...PAB_FRAMEWORKS],
  // ListBuckets returns buckets from every region, so run once per sweep
  global: true,
  // EventBridge/CloudTrail event names that should trigger a targeted re-check
  triggers: [
    'CreateBucket',
    'DeleteBucketEncryption',
    'PutBucketEncryption',
    'DeletePublicAccessBlock',
    'PutPublicAccessBlock',
    'PutBucketPolicy',
    'PutBucketAcl',
  ],

  /**
   * @param ctx {{ clients, config, region }}
   * @param target optional { resourceIds: string[] } to check only those buckets
   */
  async run(ctx, target) {
    const { clients, config, region } = ctx;
    const s3 = clients.s3(region);

    let names;
    if (target && target.resourceIds && target.resourceIds.length) {
      names = target.resourceIds;
    } else {
      try {
        const out = await s3.send(new ListBucketsCommand({}));
        names = (out.Buckets || []).map((b) => b.Name);
      } catch (err) {
        return [errorFinding(rule, 'all-buckets', 'AWS::S3::Bucket', err, region)];
      }
    }

    const perBucket = await mapLimit(names, 5, (name) => checkBucket(s3, name, config, region));
    return perBucket.flat();
  },
};

async function checkBucket(s3, name, config, region) {
  return [await checkEncryption(s3, name, config, region), await checkPublicAccess(s3, name, region)];
}

async function checkEncryption(s3, name, config, region) {
  const base = {
    ruleId: ENC_ID,
    complianceFramework: ENC_FRAMEWORKS,
    resourceId: name,
    resourceType: 'AWS::S3::Bucket',
    region,
  };
  try {
    const out = await s3.send(new GetBucketEncryptionCommand({ Bucket: name }));
    const rules = (out.ServerSideEncryptionConfiguration || {}).Rules || [];
    const algos = rules
      .map((r) => r.ApplyServerSideEncryptionByDefault && r.ApplyServerSideEncryptionByDefault.SSEAlgorithm)
      .filter(Boolean);
    const usesKms = algos.some((a) => a === 'aws:kms' || a === 'aws:kms:dsse');
    const encrypted = algos.length > 0;

    if (!encrypted) return failEnc(base, `Bucket ${name} has no default encryption rule.`);
    if (config.requireKms && !usesKms) {
      return failEnc(base, `Bucket ${name} uses SSE-S3 but this policy requires SSE-KMS.`, SEVERITY.MEDIUM);
    }
    return createFinding({
      ...base,
      severity: SEVERITY.HIGH,
      status: STATUS.PASS,
      description: `Bucket ${name} has default encryption (${algos.join(', ')}).`,
    });
  } catch (err) {
    if (errName(err) === 'ServerSideEncryptionConfigurationNotFoundError') {
      return failEnc(base, `Bucket ${name} has no default encryption configuration.`);
    }
    return errorFinding({ id: ENC_ID, frameworks: ENC_FRAMEWORKS }, name, 'AWS::S3::Bucket', err, region);
  }
}

function failEnc(base, description, severity = SEVERITY.HIGH) {
  return createFinding({
    ...base,
    severity,
    status: STATUS.FAIL,
    description,
    remediationHint:
      'Enable default encryption: aws s3api put-bucket-encryption --bucket <name> ' +
      '--server-side-encryption-configuration \'{"Rules":[{"ApplyServerSideEncryptionByDefault":{"SSEAlgorithm":"AES256"}}]}\'',
  });
}

async function checkPublicAccess(s3, name, region) {
  const base = {
    ruleId: PAB_ID,
    complianceFramework: PAB_FRAMEWORKS,
    resourceId: name,
    resourceType: 'AWS::S3::Bucket',
    region,
  };
  const hint =
    'Block all public access: aws s3api put-public-access-block --bucket <name> --public-access-block-configuration ' +
    'BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true';
  try {
    const out = await s3.send(new GetPublicAccessBlockCommand({ Bucket: name }));
    const c = out.PublicAccessBlockConfiguration || {};
    const missing = ['BlockPublicAcls', 'IgnorePublicAcls', 'BlockPublicPolicy', 'RestrictPublicBuckets'].filter(
      (k) => c[k] !== true,
    );
    if (missing.length) {
      return createFinding({
        ...base,
        severity: SEVERITY.CRITICAL,
        status: STATUS.FAIL,
        description: `Bucket ${name} Public Access Block is incomplete (not enabled: ${missing.join(', ')}).`,
        remediationHint: hint,
      });
    }
    return createFinding({
      ...base,
      severity: SEVERITY.CRITICAL,
      status: STATUS.PASS,
      description: `Bucket ${name} blocks all public access.`,
    });
  } catch (err) {
    if (errName(err) === 'NoSuchPublicAccessBlockConfiguration') {
      return createFinding({
        ...base,
        severity: SEVERITY.CRITICAL,
        status: STATUS.FAIL,
        description: `Bucket ${name} has no Public Access Block configuration.`,
        remediationHint: hint,
      });
    }
    return errorFinding({ id: PAB_ID, frameworks: PAB_FRAMEWORKS }, name, 'AWS::S3::Bucket', err, region);
  }
}

module.exports = rule;
