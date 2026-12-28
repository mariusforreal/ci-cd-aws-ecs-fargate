'use strict';

const {
  ListPoliciesCommand,
  GetPolicyVersionCommand,
  GenerateCredentialReportCommand,
  GetCredentialReportCommand,
} = require('@aws-sdk/client-iam');
const { createFinding, SEVERITY, STATUS } = require('./finding');
const { errorFinding, mapLimit } = require('./util');

const ADMIN_ID = 'IAM-ADMIN-001';
const CONSOLE_USER_RULE_ID = 'IAM-MFA-001';

// CIS control IDs are from CIS AWS Foundations v3.0.0; verify against your version.
const ADMIN_FRAMEWORKS = ['CIS-AWS-3.0:1.16', 'NIST-800-53:AC-6', 'SOC2:CC6.3'];
const MFA_FRAMEWORKS = ['CIS-AWS-3.0:1.10', 'NIST-800-53:IA-2(1)', 'SOC2:CC6.1'];

const rule = {
  id: 'IAM-HYGIENE',
  description: 'No customer-managed policy may grant *:* and every console user must have MFA',
  frameworks: [...ADMIN_FRAMEWORKS, ...MFA_FRAMEWORKS],
  triggers: [
    'CreatePolicy',
    'CreatePolicyVersion',
    'SetDefaultPolicyVersion',
    'CreateLoginProfile',
    'DeactivateMFADevice',
    'DeleteVirtualMFADevice',
  ],

  // IAM is global, so this rule runs once per sweep rather than once per region.
  global: true,

  async run(ctx) {
    const [policies, users] = await Promise.all([checkPolicies(ctx), checkMfa(ctx)]);
    return [...policies, ...users];
  },
};

const asArray = (v) => (v === undefined ? [] : Array.isArray(v) ? v : [v]);

/** True if a policy document has an Allow statement granting all actions on all resources. */
function grantsAdmin(doc) {
  return asArray(doc.Statement).some((st) => {
    if (st.Effect !== 'Allow') return false;
    if (st.NotAction !== undefined) return false;
    const allActions = asArray(st.Action).some((a) => a === '*' || a === '*:*');
    const allResources = asArray(st.Resource).some((r) => r === '*');
    return allActions && allResources;
  });
}

async function checkPolicies(ctx) {
  const iam = ctx.clients.iam;
  const policies = [];
  try {
    let marker;
    do {
      const out = await iam.send(new ListPoliciesCommand({ Scope: 'Local', Marker: marker }));
      policies.push(...(out.Policies || []));
      marker = out.IsTruncated ? out.Marker : undefined;
    } while (marker);
  } catch (err) {
    return [errorFinding({ id: ADMIN_ID, frameworks: ADMIN_FRAMEWORKS }, 'all-policies', 'AWS::IAM::Policy', err)];
  }

  const results = await mapLimit(policies, 5, async (p) => {
    const base = {
      ruleId: ADMIN_ID,
      complianceFramework: ADMIN_FRAMEWORKS,
      resourceId: p.Arn,
      resourceType: 'AWS::IAM::Policy',
    };
    try {
      const out = await iam.send(new GetPolicyVersionCommand({ PolicyArn: p.Arn, VersionId: p.DefaultVersionId }));
      // The SDK does not decode PolicyVersion.Document; it is URL-encoded JSON
      const doc = JSON.parse(decodeURIComponent(out.PolicyVersion.Document));
      if (grantsAdmin(doc)) {
        return createFinding({
          ...base,
          severity: SEVERITY.CRITICAL,
          status: STATUS.FAIL,
          description: `Policy ${p.PolicyName} grants *:* (full administrative access).`,
          remediationHint: 'Replace the wildcard with the specific actions and resources the workload needs.',
        });
      }
      return createFinding({
        ...base,
        severity: SEVERITY.CRITICAL,
        status: STATUS.PASS,
        description: `Policy ${p.PolicyName} does not grant *:*.`,
      });
    } catch (err) {
      return errorFinding({ id: ADMIN_ID, frameworks: ADMIN_FRAMEWORKS }, p.Arn, 'AWS::IAM::Policy', err);
    }
  });
  return results;
}

/** Minimal CSV line parser; the credential report has no quoted commas. */
function parseReport(csv) {
  const [header, ...rows] = csv.trim().split('\n');
  const cols = header.split(',');
  return rows.map((row) => {
    const cells = row.split(',');
    return Object.fromEntries(cols.map((c, i) => [c, cells[i]]));
  });
}

async function fetchReport(iam, sleep) {
  for (let attempt = 0; attempt < 6; attempt++) {
    const gen = await iam.send(new GenerateCredentialReportCommand({}));
    if (gen.State === 'COMPLETE') break;
    await sleep(2000);
  }
  const out = await iam.send(new GetCredentialReportCommand({}));
  return Buffer.from(out.Content).toString('utf8');
}

async function checkMfa(ctx) {
  const sleep = ctx.sleep || ((ms) => new Promise((r) => setTimeout(r, ms)));
  let csv;
  try {
    csv = await fetchReport(ctx.clients.iam, sleep);
  } catch (err) {
    return [errorFinding({ id: CONSOLE_USER_RULE_ID, frameworks: MFA_FRAMEWORKS }, 'all-users', 'AWS::IAM::User', err)];
  }

  return parseReport(csv)
    .filter((u) => u.user !== '<root_account>' && u.password_enabled === 'true')
    .map((u) => {
      const base = {
        ruleId: CONSOLE_USER_RULE_ID,
        complianceFramework: MFA_FRAMEWORKS,
        resourceId: u.user,
        resourceType: 'AWS::IAM::User',
        severity: SEVERITY.HIGH,
      };
      if (u.mfa_active === 'true') {
        return createFinding({ ...base, status: STATUS.PASS, description: `User ${u.user} has MFA enabled.` });
      }
      return createFinding({
        ...base,
        status: STATUS.FAIL,
        description: `User ${u.user} has console access but no MFA device.`,
        remediationHint: 'Register a virtual or hardware MFA device, or remove the console password.',
      });
    });
}

module.exports = rule;
module.exports.grantsAdmin = grantsAdmin;
