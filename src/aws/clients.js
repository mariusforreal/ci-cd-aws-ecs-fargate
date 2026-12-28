'use strict';

const { S3Client } = require('@aws-sdk/client-s3');
const { EC2Client } = require('@aws-sdk/client-ec2');
const { IAMClient } = require('@aws-sdk/client-iam');

// Adaptive retries back off when AWS throttles us, which matters for sweeps.
const common = { maxAttempts: 5, retryMode: 'adaptive' };

/**
 * Create SDK v3 clients. Regional clients are cached per region.
 * IAM is a global service; its API is signed for us-east-1.
 */
function createClients() {
  const cache = new Map();
  const iam = new IAMClient({ ...common, region: 'us-east-1' });

  return {
    iam,
    s3(region) {
      const key = `s3:${region}`;
      if (!cache.has(key)) {
        // followRegionRedirects lets one client read buckets in any region
        cache.set(key, new S3Client({ ...common, region, followRegionRedirects: true }));
      }
      return cache.get(key);
    },
    ec2(region) {
      const key = `ec2:${region}`;
      if (!cache.has(key)) cache.set(key, new EC2Client({ ...common, region }));
      return cache.get(key);
    },
  };
}

module.exports = { createClients };
