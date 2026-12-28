'use strict';

const { loadConfig } = require('../src/config');
const { createClients } = require('../src/aws/clients');

const silentLogger = {
  info() {},
  warn() {},
  error() {},
  debug() {},
};

function testConfig(extra = {}) {
  return {
    ...loadConfig({ AWS_REGION: 'us-east-2' }),
    schedulerEnabled: false,
    scanOnStart: false,
    apiToken: 'test-token',
    webhookSecret: 'test-secret',
    ...extra,
  };
}

/** Real SDK clients; tests intercept them with aws-sdk-client-mock. */
function testClients() {
  return createClients();
}

module.exports = { silentLogger, testConfig, testClients };
