'use strict';

const { DescribeSecurityGroupsCommand } = require('@aws-sdk/client-ec2');
const { createFinding, SEVERITY, STATUS } = require('./finding');
const { errorFinding } = require('./util');

const SENSITIVE_PORTS = [22, 3389, 3306, 5432];
const PORT_NAMES = { 22: 'SSH', 3389: 'RDP', 3306: 'MySQL', 5432: 'PostgreSQL' };

// CIS control IDs are from CIS AWS Foundations v3.0.0; verify against your version.
const FRAMEWORKS = ['CIS-AWS-3.0:5.2', 'CIS-AWS-3.0:5.3', 'NIST-800-53:SC-7', 'SOC2:CC6.6'];

const rule = {
  id: 'SG-OPEN-001',
  description: 'Security groups must not allow 0.0.0.0/0 or ::/0 ingress on SSH, RDP, MySQL or PostgreSQL',
  frameworks: FRAMEWORKS,
  triggers: [
    'AuthorizeSecurityGroupIngress',
    'ModifySecurityGroupRules',
    'CreateSecurityGroup',
  ],

  async run(ctx, target) {
    const { clients, region } = ctx;
    const ec2 = clients.ec2(region);
    const ids = target && target.resourceIds && target.resourceIds.length ? target.resourceIds : null;

    const groups = [];
    try {
      let token;
      do {
        const out = await ec2.send(
          new DescribeSecurityGroupsCommand({ GroupIds: ids || undefined, NextToken: token }),
        );
        groups.push(...(out.SecurityGroups || []));
        token = out.NextToken;
      } while (token);
    } catch (err) {
      return [errorFinding(rule, ids ? ids.join(',') : 'all-security-groups', 'AWS::EC2::SecurityGroup', err, region)];
    }

    return groups.map((sg) => evaluate(sg, region));
  },
};

/** Sensitive ports that a permission opens, given its protocol and port range. */
function exposedPorts(perm) {
  if (perm.IpProtocol === '-1') return SENSITIVE_PORTS; // all protocols, all ports
  if (perm.IpProtocol !== 'tcp' && perm.IpProtocol !== '6') return [];
  const from = perm.FromPort;
  const to = perm.ToPort;
  if (from === undefined || to === undefined) return [];
  return SENSITIVE_PORTS.filter((p) => p >= from && p <= to);
}

function evaluate(sg, region) {
  const hits = new Set();
  for (const perm of sg.IpPermissions || []) {
    const open =
      (perm.IpRanges || []).some((r) => r.CidrIp === '0.0.0.0/0') ||
      (perm.Ipv6Ranges || []).some((r) => r.CidrIpv6 === '::/0');
    if (!open) continue;
    for (const p of exposedPorts(perm)) hits.add(p);
  }

  const base = {
    ruleId: rule.id,
    complianceFramework: FRAMEWORKS,
    resourceId: sg.GroupId,
    resourceType: 'AWS::EC2::SecurityGroup',
    region,
  };

  if (hits.size === 0) {
    return createFinding({
      ...base,
      severity: SEVERITY.HIGH,
      status: STATUS.PASS,
      description: `Security group ${sg.GroupId} (${sg.GroupName}) has no world-open sensitive ports.`,
    });
  }

  const ports = [...hits].sort((a, b) => a - b);
  const label = ports.map((p) => `${p}/${PORT_NAMES[p]}`).join(', ');
  return createFinding({
    ...base,
    severity: SEVERITY.CRITICAL,
    status: STATUS.FAIL,
    description: `Security group ${sg.GroupId} (${sg.GroupName}) allows ingress from 0.0.0.0/0 or ::/0 on ${label}.`,
    remediationHint:
      `Restrict the source to known CIDRs or a bastion/SSM path: aws ec2 revoke-security-group-ingress ` +
      `--group-id ${sg.GroupId} --protocol tcp --port <port> --cidr 0.0.0.0/0`,
  });
}

module.exports = rule;
module.exports.evaluate = evaluate;
