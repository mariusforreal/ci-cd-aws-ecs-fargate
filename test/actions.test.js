'use strict';

const { test, beforeEach } = require('node:test');
const assert = require('node:assert');
const { mockClient } = require('aws-sdk-client-mock');
const { S3Client, PutBucketEncryptionCommand } = require('@aws-sdk/client-s3');
const { createNotifier } = require('../src/actions/notifier');
const { createRemediator } = require('../src/actions/remediation');
const { createFinding } = require('../src/rules/finding');
const { silentLogger, testConfig, testClients } = require('./helpers');

const s3Mock = mockClient(S3Client);
beforeEach(() => s3Mock.reset());

const finding = (over = {}) =>
  createFinding({
    ruleId: 'S3-ENC-001',
    severity: 'HIGH',
    resourceId: 'bucket-1',
    resourceType: 'AWS::S3::Bucket',
    status: 'FAIL',
    description: 'Bucket bucket-1 has no default encryption configuration.',
    region: 'us-east-2',
    ...over,
  });

test('notifier sends only HIGH and CRITICAL FAIL findings in Slack format', async () => {
  const sent = [];
  const notifier = createNotifier({
    config: testConfig({ notifyUrl: 'https://hooks.example/x', notifyFormat: 'SLACK', notifyMinSeverity: 'HIGH' }),
    logger: silentLogger,
    fetchImpl: async (u, opts) => {
      sent.push(JSON.parse(opts.body));
      return { ok: true, status: 200 };
    },
  });
  const res = await notifier.notify([
    finding({ severity: 'CRITICAL', resourceId: 'a' }),
    finding({ severity: 'LOW', resourceId: 'b' }),
    finding({ status: 'PASS', resourceId: 'c' }),
  ]);
  assert.strictEqual(res.sent, true);
  assert.strictEqual(sent[0].attachments.length, 1);
  assert.match(sent[0].attachments[0].title, /CRITICAL/);
});

test('notifier builds a Teams MessageCard', async () => {
  const notifier = createNotifier({
    config: testConfig({ notifyUrl: 'https://x', notifyFormat: 'TEAMS' }),
    logger: silentLogger,
  });
  assert.strictEqual(notifier.build([finding()])['@type'], 'MessageCard');
});

test('notifier does nothing without a URL and never throws on failure', async () => {
  const off = createNotifier({ config: testConfig({ notifyUrl: '' }), logger: silentLogger });
  assert.strictEqual((await off.notify([finding()])).sent, false);

  const broken = createNotifier({
    config: testConfig({ notifyUrl: 'https://x' }),
    logger: silentLogger,
    fetchImpl: async () => {
      throw new Error('network down');
    },
  });
  assert.strictEqual((await broken.notify([finding()])).sent, false);
});

test('remediation is a dry run by default and changes nothing', async () => {
  const r = createRemediator({ config: testConfig(), logger: silentLogger, clients: testClients() });
  const out = await r.remediate([finding()]);
  assert.strictEqual(out[0].outcome, 'dry-run');
  assert.strictEqual(s3Mock.commandCalls(PutBucketEncryptionCommand).length, 0);
});

test('with AUTO_REMEDIATE=true it enables default SSE-S3 encryption', async () => {
  s3Mock.on(PutBucketEncryptionCommand).resolves({});
  const r = createRemediator({
    config: testConfig({ autoRemediate: true }),
    logger: silentLogger,
    clients: testClients(),
  });
  const out = await r.remediate([finding()]);
  assert.strictEqual(out[0].outcome, 'applied');
  const call = s3Mock.commandCalls(PutBucketEncryptionCommand)[0].args[0].input;
  assert.strictEqual(call.Bucket, 'bucket-1');
  assert.strictEqual(call.ServerSideEncryptionConfiguration.Rules[0].ApplyServerSideEncryptionByDefault.SSEAlgorithm, 'AES256');
});

test('it never remediates unsupported rules or the REQUIRE_KMS case, and survives failures', async () => {
  s3Mock.on(PutBucketEncryptionCommand).rejects(Object.assign(new Error('x'), { name: 'AccessDenied' }));
  const r = createRemediator({
    config: testConfig({ autoRemediate: true }),
    logger: silentLogger,
    clients: testClients(),
  });
  const out = await r.remediate([
    finding({ ruleId: 'S3-PAB-001', resourceId: 'p' }),
    finding({ description: 'Bucket k uses SSE-S3 but this policy requires SSE-KMS.', resourceId: 'k' }),
    finding({ resourceId: 'boom' }),
  ]);
  assert.deepStrictEqual(out.map((o) => o.outcome), ['skipped', 'failed']);
});
