const { test, before, after } = require('node:test');
const assert = require('node:assert');
const { build } = require('../app');
const { silentLogger, testConfig, testClients } = require('./helpers');

let server;
let baseUrl;
let ctx;

before(async () => {
  // No rules: these tests cover HTTP behaviour only and must not touch AWS
  ctx = build({ config: testConfig(), logger: silentLogger, clients: testClients(), rules: [] });
  await new Promise((resolve) => {
    server = ctx.app.listen(0, '127.0.0.1', resolve);
  });
  baseUrl = `http://127.0.0.1:${server.address().port}`;
});

after(() => new Promise((resolve) => server.close(resolve)));

const auth = { Authorization: 'Bearer test-token' };

test('GET /health returns ok without authentication', async () => {
  const res = await fetch(`${baseUrl}/health`);
  assert.strictEqual(res.status, 200);
  assert.deepStrictEqual(await res.json(), { status: 'ok' });
});

test('GET / serves the dashboard', async () => {
  const res = await fetch(baseUrl);
  assert.strictEqual(res.status, 200);
  assert.match(await res.text(), /Compliance Auditor/);
});

test('security headers are set and x-powered-by is hidden', async () => {
  const res = await fetch(baseUrl);
  assert.strictEqual(res.headers.get('x-content-type-options'), 'nosniff');
  assert.strictEqual(res.headers.get('x-powered-by'), null);
  assert.match(res.headers.get('content-security-policy'), /default-src 'self'/);
});

test('GET /api/findings requires a bearer token', async () => {
  assert.strictEqual((await fetch(`${baseUrl}/api/findings`)).status, 401);
  const bad = await fetch(`${baseUrl}/api/findings`, { headers: { Authorization: 'Bearer nope' } });
  assert.strictEqual(bad.status, 401);
});

test('GET /api/findings returns a summary with a valid token', async () => {
  const res = await fetch(`${baseUrl}/api/findings`, { headers: auth });
  assert.strictEqual(res.status, 200);
  const body = await res.json();
  assert.deepStrictEqual(body.findings, []);
  assert.strictEqual(body.summary.score, null); // nothing evaluated is not "100%"
});

test('POST /api/scan requires a token and starts a scan', async () => {
  assert.strictEqual((await fetch(`${baseUrl}/api/scan`, { method: 'POST' })).status, 401);
  const res = await fetch(`${baseUrl}/api/scan`, { method: 'POST', headers: auth });
  assert.ok([202, 409].includes(res.status));
});

test('the API is closed (503) when no API_TOKEN is configured', async () => {
  const noToken = build({
    config: testConfig({ apiToken: '' }),
    logger: silentLogger,
    clients: testClients(),
    rules: [],
  });
  const s = await new Promise((resolve) => {
    const srv = noToken.app.listen(0, '127.0.0.1', () => resolve(srv));
  });
  const res = await fetch(`http://127.0.0.1:${s.address().port}/api/findings`);
  assert.strictEqual(res.status, 503);
  await new Promise((resolve) => s.close(resolve));
});

test('unknown API paths return JSON 404', async () => {
  const res = await fetch(`${baseUrl}/api/nope`);
  assert.strictEqual(res.status, 404);
  assert.deepStrictEqual(await res.json(), { error: 'not found' });
});
