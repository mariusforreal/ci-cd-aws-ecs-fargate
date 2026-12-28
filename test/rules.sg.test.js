'use strict';

const { test, beforeEach } = require('node:test');
const assert = require('node:assert');
const { mockClient } = require('aws-sdk-client-mock');
const { EC2Client, DescribeSecurityGroupsCommand } = require('@aws-sdk/client-ec2');
const rule = require('../src/rules/openSecurityGroups');
const { testConfig, testClients } = require('./helpers');

const ec2Mock = mockClient(EC2Client);
const ctx = () => ({ clients: testClients(), config: testConfig(), region: 'us-east-2' });

const sg = (id, perms) => ({ GroupId: id, GroupName: `name-${id}`, IpPermissions: perms });
const tcp = (from, to, cidr = '0.0.0.0/0') => ({
  IpProtocol: 'tcp',
  FromPort: from,
  ToPort: to,
  IpRanges: [{ CidrIp: cidr }],
});

beforeEach(() => ec2Mock.reset());

test('flags SSH open to the world as CRITICAL', async () => {
  ec2Mock.on(DescribeSecurityGroupsCommand).resolves({ SecurityGroups: [sg('sg-1', [tcp(22, 22)])] });
  const [f] = await rule.run(ctx());
  assert.strictEqual(f.status, 'FAIL');
  assert.strictEqual(f.severity, 'CRITICAL');
  assert.match(f.description, /22\/SSH/);
});

test('flags IPv6 ::/0 exposure', async () => {
  ec2Mock.on(DescribeSecurityGroupsCommand).resolves({
    SecurityGroups: [
      sg('sg-6', [{ IpProtocol: 'tcp', FromPort: 3389, ToPort: 3389, Ipv6Ranges: [{ CidrIpv6: '::/0' }] }]),
    ],
  });
  const [f] = await rule.run(ctx());
  assert.strictEqual(f.status, 'FAIL');
  assert.match(f.description, /3389\/RDP/);
});

test('a wide port range that covers sensitive ports is flagged', async () => {
  ec2Mock.on(DescribeSecurityGroupsCommand).resolves({ SecurityGroups: [sg('sg-r', [tcp(0, 65535)])] });
  const [f] = await rule.run(ctx());
  assert.strictEqual(f.status, 'FAIL');
  for (const p of ['22/SSH', '3389/RDP', '3306/MySQL', '5432/PostgreSQL']) assert.match(f.description, new RegExp(p));
});

test('protocol -1 (all traffic) open to the world is flagged', async () => {
  ec2Mock.on(DescribeSecurityGroupsCommand).resolves({
    SecurityGroups: [sg('sg-all', [{ IpProtocol: '-1', IpRanges: [{ CidrIp: '0.0.0.0/0' }] }])],
  });
  assert.strictEqual((await rule.run(ctx()))[0].status, 'FAIL');
});

test('public HTTPS and restricted SSH pass', async () => {
  ec2Mock.on(DescribeSecurityGroupsCommand).resolves({
    SecurityGroups: [sg('sg-web', [tcp(443, 443)]), sg('sg-ssh', [tcp(22, 22, '10.0.0.0/8')])],
  });
  const findings = await rule.run(ctx());
  assert.ok(findings.every((f) => f.status === 'PASS'));
});

test('UDP on a sensitive port number is not flagged', async () => {
  ec2Mock.on(DescribeSecurityGroupsCommand).resolves({
    SecurityGroups: [sg('sg-udp', [{ IpProtocol: 'udp', FromPort: 22, ToPort: 22, IpRanges: [{ CidrIp: '0.0.0.0/0' }] }])],
  });
  assert.strictEqual((await rule.run(ctx()))[0].status, 'PASS');
});

test('follows pagination', async () => {
  ec2Mock
    .on(DescribeSecurityGroupsCommand)
    .resolvesOnce({ SecurityGroups: [sg('sg-a', [])], NextToken: 't' })
    .resolvesOnce({ SecurityGroups: [sg('sg-b', [])] });
  assert.strictEqual((await rule.run(ctx())).length, 2);
});

test('UnauthorizedOperation yields an ERROR finding', async () => {
  ec2Mock.on(DescribeSecurityGroupsCommand).rejects(Object.assign(new Error('x'), { name: 'UnauthorizedOperation' }));
  const [f] = await rule.run(ctx());
  assert.strictEqual(f.status, 'ERROR');
});
