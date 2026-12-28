'use strict';

const { test, beforeEach, afterEach } = require('node:test');
const assert = require('node:assert');
const { mockClient } = require('aws-sdk-client-mock');
const {
  S3Client,
  ListBucketsCommand,
  GetBucketEncryptionCommand,
  GetPublicAccessBlockCommand,
} = require('@aws-sdk/client-s3');
const rule = require('../src/rules/s3EncryptionAndPublicAccess');
const { testConfig, testClients } = require('./helpers');

const s3Mock = mockClient(S3Client);
const ctx = (config) => ({ clients: testClients(), config: config || testConfig(), region: 'us-east-2' });

const noSuchEncryption = Object.assign(new Error('x'), { name: 'ServerSideEncryptionConfigurationNotFoundError' });
const noPab = Object.assign(new Error('x'), { name: 'NoSuchPublicAccessBlockConfiguration' });
const denied = Object.assign(new Error('x'), { name: 'AccessDenied' });
const fullPab = {
  PublicAccessBlockConfiguration: {
    BlockPublicAcls: true,
    IgnorePublicAcls: true,
    BlockPublicPolicy: true,
    RestrictPublicBuckets: true,
  },
};
const sse = (alg) => ({
  ServerSideEncryptionConfiguration: { Rules: [{ ApplyServerSideEncryptionByDefault: { SSEAlgorithm: alg } }] },
});

beforeEach(() => s3Mock.reset());
afterEach(() => s3Mock.reset());

const by = (findings, ruleId) => findings.filter((f) => f.ruleId === ruleId);

test('flags a bucket with no encryption and no public access block', async () => {
  s3Mock.on(ListBucketsCommand).resolves({ Buckets: [{ Name: 'bad-bucket' }] });
  s3Mock.on(GetBucketEncryptionCommand).rejects(noSuchEncryption);
  s3Mock.on(GetPublicAccessBlockCommand).rejects(noPab);

  const findings = await rule.run(ctx());
  const enc = by(findings, 'S3-ENC-001')[0];
  const pab = by(findings, 'S3-PAB-001')[0];
  assert.strictEqual(enc.status, 'FAIL');
  assert.strictEqual(enc.resourceId, 'bad-bucket');
  assert.strictEqual(pab.status, 'FAIL');
  assert.strictEqual(pab.severity, 'CRITICAL');
});

test('passes an encrypted bucket with a full public access block', async () => {
  s3Mock.on(ListBucketsCommand).resolves({ Buckets: [{ Name: 'good-bucket' }] });
  s3Mock.on(GetBucketEncryptionCommand).resolves(sse('AES256'));
  s3Mock.on(GetPublicAccessBlockCommand).resolves(fullPab);

  const findings = await rule.run(ctx());
  assert.ok(findings.every((f) => f.status === 'PASS'));
});

test('flags a partially enabled public access block', async () => {
  s3Mock.on(ListBucketsCommand).resolves({ Buckets: [{ Name: 'partial' }] });
  s3Mock.on(GetBucketEncryptionCommand).resolves(sse('AES256'));
  s3Mock.on(GetPublicAccessBlockCommand).resolves({
    PublicAccessBlockConfiguration: { ...fullPab.PublicAccessBlockConfiguration, BlockPublicPolicy: false },
  });

  const pab = by(await rule.run(ctx()), 'S3-PAB-001')[0];
  assert.strictEqual(pab.status, 'FAIL');
  assert.match(pab.description, /BlockPublicPolicy/);
});

test('REQUIRE_KMS flags SSE-S3 buckets and accepts KMS', async () => {
  s3Mock.on(ListBucketsCommand).resolves({ Buckets: [{ Name: 'a' }, { Name: 'b' }] });
  s3Mock.on(GetBucketEncryptionCommand, { Bucket: 'a' }).resolves(sse('AES256'));
  s3Mock.on(GetBucketEncryptionCommand, { Bucket: 'b' }).resolves(sse('aws:kms'));
  s3Mock.on(GetPublicAccessBlockCommand).resolves(fullPab);

  const enc = by(await rule.run(ctx(testConfig({ requireKms: true }))), 'S3-ENC-001');
  assert.strictEqual(enc.find((f) => f.resourceId === 'a').status, 'FAIL');
  assert.strictEqual(enc.find((f) => f.resourceId === 'b').status, 'PASS');
});

test('AccessDenied on ListBuckets yields an ERROR finding, not a PASS', async () => {
  s3Mock.on(ListBucketsCommand).rejects(denied);
  const findings = await rule.run(ctx());
  assert.strictEqual(findings.length, 1);
  assert.strictEqual(findings[0].status, 'ERROR');
});

test('AccessDenied on a bucket check yields ERROR for that check only', async () => {
  s3Mock.on(ListBucketsCommand).resolves({ Buckets: [{ Name: 'x' }] });
  s3Mock.on(GetBucketEncryptionCommand).rejects(denied);
  s3Mock.on(GetPublicAccessBlockCommand).resolves(fullPab);

  const findings = await rule.run(ctx());
  assert.strictEqual(by(findings, 'S3-ENC-001')[0].status, 'ERROR');
  assert.strictEqual(by(findings, 'S3-PAB-001')[0].status, 'PASS');
});

test('a targeted run checks only the named buckets and skips ListBuckets', async () => {
  s3Mock.on(GetBucketEncryptionCommand).resolves(sse('AES256'));
  s3Mock.on(GetPublicAccessBlockCommand).resolves(fullPab);

  const findings = await rule.run(ctx(), { resourceIds: ['only-this'] });
  assert.ok(findings.every((f) => f.resourceId === 'only-this'));
  assert.strictEqual(s3Mock.commandCalls(ListBucketsCommand).length, 0);
});

test('findings carry the standard fields and framework mappings', async () => {
  s3Mock.on(ListBucketsCommand).resolves({ Buckets: [{ Name: 'z' }] });
  s3Mock.on(GetBucketEncryptionCommand).rejects(noSuchEncryption);
  s3Mock.on(GetPublicAccessBlockCommand).resolves(fullPab);

  const f = by(await rule.run(ctx()), 'S3-ENC-001')[0];
  for (const key of [
    'ruleId', 'complianceFramework', 'severity', 'resourceId', 'resourceType',
    'status', 'description', 'remediationHint', 'timestamp',
  ]) {
    assert.ok(key in f, `missing ${key}`);
  }
  assert.ok(f.complianceFramework.some((c) => c.startsWith('NIST-800-53:')));
  assert.ok(!Number.isNaN(Date.parse(f.timestamp)));
});
