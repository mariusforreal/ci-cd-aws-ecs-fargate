'use strict';

const { test } = require('node:test');
const assert = require('node:assert');
const { FindingsStore } = require('../src/scanner/store');
const { createFinding } = require('../src/rules/finding');

const f = (resourceId, status, severity = 'HIGH') =>
  createFinding({ ruleId: 'R1', severity, resourceId, resourceType: 'T', status, description: 'd' });

test('a new FAIL is reported once, then not again', () => {
  const store = new FindingsStore();
  assert.strictEqual(store.apply('R1', [f('a', 'FAIL')], { full: true }).added.length, 1);
  assert.strictEqual(store.apply('R1', [f('a', 'FAIL')], { full: true }).added.length, 0);
});

test('an escalated severity is reported', () => {
  const store = new FindingsStore();
  store.apply('R1', [f('a', 'FAIL', 'MEDIUM')], { full: true });
  assert.strictEqual(store.apply('R1', [f('a', 'FAIL', 'CRITICAL')], { full: true }).escalated.length, 1);
});

test('FAIL to PASS is resolved, and a deleted resource is removed on a full sweep', () => {
  const store = new FindingsStore();
  store.apply('R1', [f('a', 'FAIL'), f('b', 'FAIL')], { full: true });
  const out = store.apply('R1', [f('a', 'PASS')], { full: true });
  assert.strictEqual(out.resolved.length, 2);
  assert.strictEqual(store.active().length, 0);
  assert.strictEqual(store.all().length, 1);
});

test('a targeted run does not delete other resources', () => {
  const store = new FindingsStore();
  store.apply('R1', [f('a', 'FAIL'), f('b', 'FAIL')], { full: true });
  store.apply('R1', [f('a', 'PASS')], { full: false });
  assert.strictEqual(store.active().length, 1);
});

test('an ERROR never overwrites a known result', () => {
  const store = new FindingsStore();
  store.apply('R1', [f('a', 'FAIL')], { full: true });
  store.apply('R1', [f('a', 'ERROR')], { full: true });
  assert.strictEqual(store.active().length, 1);
});

test('the score is null when nothing was evaluated, never 100', () => {
  const store = new FindingsStore();
  assert.strictEqual(store.summary().score, null);
  store.apply('R1', [f('a', 'ERROR')], { full: true });
  assert.strictEqual(store.summary().score, null);
  assert.strictEqual(store.summary().errors, 1);
});

test('score is passed / evaluated and active() sorts by severity', () => {
  const store = new FindingsStore();
  store.apply('R1', [f('a', 'PASS'), f('b', 'FAIL', 'LOW'), f('c', 'FAIL', 'CRITICAL'), f('d', 'PASS')], { full: true });
  assert.strictEqual(store.summary().score, 50);
  assert.deepStrictEqual(store.active().map((x) => x.resourceId), ['c', 'b']);
});
