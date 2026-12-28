'use strict';

const { test, beforeEach } = require('node:test');
const assert = require('node:assert');
const { mockClient } = require('aws-sdk-client-mock');
const {
  IAMClient,
  ListPoliciesCommand,
  GetPolicyVersionCommand,
  GenerateCredentialReportCommand,
  GetCredentialReportCommand,
} = require('@aws-sdk/client-iam');
const rule = require('../src/rules/overlyPermissiveIam');
const { testConfig, testClients } = require('./helpers');

const iamMock = mockClient(IAMClient);
const ctx = () => ({ clients: testClients(), config: testConfig(), region: 'us-east-2', sleep: async () => {} });

const doc = (statement) => encodeURIComponent(JSON.stringify({ Version: '2012-10-17', Statement: statement }));
const report = (rows) =>
  Buffer.from(
    ['user,password_enabled,mfa_active', '<root_account>,not_supported,false', ...rows].join('\n'),
  );

function stubPolicies(policies) {
  iamMock.on(ListPoliciesCommand).resolves({
    Policies: Object.keys(policies).map((n) => ({ PolicyName: n, Arn: `arn:aws:iam::1:policy/${n}`, DefaultVersionId: 'v1' })),
  });
  for (const [name, statement] of Object.entries(policies)) {
    iamMock
      .on(GetPolicyVersionCommand, { PolicyArn: `arn:aws:iam::1:policy/${name}` })
      .resolves({ PolicyVersion: { Document: doc(statement) } });
  }
}

function stubReport(rows) {
  iamMock.on(GenerateCredentialReportCommand).resolves({ State: 'COMPLETE' });
  iamMock.on(GetCredentialReportCommand).resolves({ Content: report(rows) });
}

beforeEach(() => iamMock.reset());

const admin = (findings) => findings.filter((f) => f.ruleId === 'IAM-ADMIN-001');
const mfa = (findings) => findings.filter((f) => f.ruleId === 'IAM-MFA-001');

test('flags a policy that allows *:* and passes a scoped one', async () => {
  stubPolicies({
    god: [{ Effect: 'Allow', Action: '*', Resource: '*' }],
    scoped: [{ Effect: 'Allow', Action: 's3:GetObject', Resource: 'arn:aws:s3:::b/*' }],
  });
  stubReport([]);
  const f = admin(await rule.run(ctx()));
  assert.strictEqual(f.find((x) => x.resourceId.endsWith('/god')).status, 'FAIL');
  assert.strictEqual(f.find((x) => x.resourceId.endsWith('/scoped')).status, 'PASS');
});

test('handles array actions, "*:*" and a single-object Statement', async () => {
  stubPolicies({
    arr: [{ Effect: 'Allow', Action: ['s3:List*', '*'], Resource: ['*'] }],
    star: { Effect: 'Allow', Action: '*:*', Resource: '*' },
  });
  stubReport([]);
  const f = admin(await rule.run(ctx()));
  assert.ok(f.every((x) => x.status === 'FAIL'));
});

test('a Deny *:* statement and a wildcard action on a scoped resource do not fail', async () => {
  stubPolicies({
    deny: [{ Effect: 'Deny', Action: '*', Resource: '*' }],
    scopedStar: [{ Effect: 'Allow', Action: '*', Resource: 'arn:aws:s3:::only-this' }],
  });
  stubReport([]);
  assert.ok(admin(await rule.run(ctx())).every((x) => x.status === 'PASS'));
});

test('flags console users without MFA, ignores root and users without a password', async () => {
  stubPolicies({});
  stubReport(['alice,true,true', 'bob,true,false', 'ci-bot,false,false']);
  const f = mfa(await rule.run(ctx()));
  assert.deepStrictEqual(f.map((x) => `${x.resourceId}:${x.status}`).sort(), ['alice:PASS', 'bob:FAIL']);
  assert.strictEqual(f.find((x) => x.resourceId === 'bob').severity, 'HIGH');
});

test('waits for the credential report to be generated', async () => {
  stubPolicies({});
  iamMock
    .on(GenerateCredentialReportCommand)
    .resolvesOnce({ State: 'INPROGRESS' })
    .resolves({ State: 'COMPLETE' });
  iamMock.on(GetCredentialReportCommand).resolves({ Content: report(['carol,true,false']) });
  assert.strictEqual(mfa(await rule.run(ctx()))[0].status, 'FAIL');
});

test('AccessDenied on the policy list and the report yields ERROR findings', async () => {
  const denied = Object.assign(new Error('x'), { name: 'AccessDenied' });
  iamMock.on(ListPoliciesCommand).rejects(denied);
  iamMock.on(GenerateCredentialReportCommand).rejects(denied);
  const findings = await rule.run(ctx());
  assert.strictEqual(findings.length, 2);
  assert.ok(findings.every((f) => f.status === 'ERROR'));
});
