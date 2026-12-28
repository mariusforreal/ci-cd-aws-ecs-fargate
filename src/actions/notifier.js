'use strict';

const { SEVERITY_RANK } = require('../rules/finding');

const COLORS = { CRITICAL: '#b71c1c', HIGH: '#e65100' };
const EMOJI = { CRITICAL: ':rotating_light:', HIGH: ':warning:' };

function slackPayload(findings) {
  return {
    text: `Compliance drift detected: ${findings.length} finding(s)`,
    attachments: findings.slice(0, 10).map((f) => ({
      color: COLORS[f.severity] || '#757575',
      title: `${EMOJI[f.severity] || ''} [${f.severity}] ${f.ruleId}`,
      text: f.description,
      fields: [
        { title: 'Resource', value: `${f.resourceType}\n${f.resourceId}`, short: true },
        { title: 'Region', value: f.region, short: true },
        { title: 'Frameworks', value: f.complianceFramework.join(', ') || 'n/a', short: false },
        { title: 'Remediation', value: f.remediationHint || 'n/a', short: false },
      ],
      ts: Math.floor(Date.parse(f.timestamp) / 1000),
    })),
  };
}

function teamsPayload(findings) {
  return {
    '@type': 'MessageCard',
    '@context': 'https://schema.org/extensions',
    summary: `Compliance drift detected: ${findings.length} finding(s)`,
    themeColor: findings.some((f) => f.severity === 'CRITICAL') ? 'B71C1C' : 'E65100',
    title: `Compliance drift detected: ${findings.length} finding(s)`,
    sections: findings.slice(0, 10).map((f) => ({
      activityTitle: `[${f.severity}] ${f.ruleId}`,
      activitySubtitle: `${f.resourceType} ${f.resourceId} (${f.region})`,
      text: f.description,
      facts: [
        { name: 'Frameworks', value: f.complianceFramework.join(', ') || 'n/a' },
        { name: 'Remediation', value: f.remediationHint || 'n/a' },
      ],
    })),
  };
}

/**
 * Webhook notifier. Only findings at or above minSeverity are sent. The
 * webhook URL is a secret and is never logged.
 */
function createNotifier({ config, logger, fetchImpl = fetch }) {
  const min = SEVERITY_RANK[config.notifyMinSeverity] || SEVERITY_RANK.HIGH;

  return {
    enabled: Boolean(config.notifyUrl),

    build(findings) {
      return config.notifyFormat === 'TEAMS' ? teamsPayload(findings) : slackPayload(findings);
    },

    /** Never throws: a failed alert must not break a scan. */
    async notify(findings) {
      if (!config.notifyUrl) return { sent: false, reason: 'not-configured' };
      const relevant = findings.filter((f) => f.status === 'FAIL' && SEVERITY_RANK[f.severity] >= min);
      if (relevant.length === 0) return { sent: false, reason: 'nothing-to-send' };

      try {
        const res = await fetchImpl(config.notifyUrl, {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify(this.build(relevant)),
          signal: AbortSignal.timeout(10000),
        });
        if (!res.ok) {
          logger.warn({ status: res.status }, 'notification webhook returned an error');
          return { sent: false, reason: `http-${res.status}` };
        }
        logger.info({ count: relevant.length }, 'notification sent');
        return { sent: true, count: relevant.length };
      } catch (err) {
        logger.warn({ err: err.message }, 'notification webhook failed');
        return { sent: false, reason: 'request-failed' };
      }
    },
  };
}

module.exports = { createNotifier, slackPayload, teamsPayload };
