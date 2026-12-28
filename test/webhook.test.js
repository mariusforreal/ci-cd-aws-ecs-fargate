'use strict';

const { test, before, after } = require('node:test');
const assert = require('node:assert');
const { build } = require('../app');
const { silentLogger, testConfig, testClients } = require('./helpers');

let server;
let url;
const calls = [];

// A fake rule so we can see which targeted checks the webhook triggers
const fakeRule = {
  id: 'FAKE',
  description: 'fake',
  frameworks: [],
  triggers: ['PutBucketEncryption'],
  async run(ctx, target) {
    calls.push(target);
    return [];
  },
};

before(async () => {
  const { app } = build({
    config: testConfig(),
    logger: silentLogger,
    clients: testClients(),
    rules: [fakeRule],
  });
  await new Promise((resolve) => {
    server = app.listen(0, '127.0.0.1', resolve);
  });
  url = `http://127.0.0.1:${server.address().port}/api/webhooks/eventbridge`;
});

after(() => new Promise((resolve) => server.close(resolve)));

const post = (body, secret) =>
  fetch(url, {
    method: 'POST',
    headers: { 'content-type': 'application/json', ...(secret ? { 'x-webhook-secret': secret } : {}) },
    body: JSON.stringify(body),
  });

const event = {
  region: 'us-east-2',
  detail: { eventName: 'PutBucketEncryption', requestParameters: { bucketName: 'my-bucket' } },
};

test('rejects a missing or wrong secret', async () => {
  assert.strictEqual((await post(event)).status, 401);
  assert.strictEqual((await post(event, 'wrong')).status, 401);
  assert.strictEqual(calls.length, 0);
});

test('accepts a valid event and runs a targeted check for that bucket', async () => {
  const res = await post(event, 'test-secret');
  assert.strictEqual(res.status, 202);
  await new Promise((r) => setTimeout(r, 50)); // the check runs in the background
  assert.deepStrictEqual(calls[0], { resourceIds: ['my-bucket'] });
});

test('rejects an event without detail.eventName', async () => {
  assert.strictEqual((await post({ detail: {} }, 'test-secret')).status, 400);
});

test('an event no rule listens to is accepted and triggers nothing', async () => {
  const before = calls.length;
  const res = await post({ detail: { eventName: 'SomethingElse' } }, 'test-secret');
  assert.strictEqual(res.status, 202);
  await new Promise((r) => setTimeout(r, 50));
  assert.strictEqual(calls.length, before);
});

test('is disabled (503) when no secret is configured', async () => {
  const { app } = build({
    config: testConfig({ webhookSecret: '' }),
    logger: silentLogger,
    clients: testClients(),
    rules: [],
  });
  const s = await new Promise((resolve) => {
    const srv = app.listen(0, '127.0.0.1', () => resolve(srv));
  });
  const res = await fetch(`http://127.0.0.1:${s.address().port}/api/webhooks/eventbridge`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(event),
  });
  assert.strictEqual(res.status, 503);
  await new Promise((resolve) => s.close(resolve));
});
