'use strict';

/**
 * Runs rule modules, isolates failures per rule, and only allows one sweep
 * at a time. After each run it updates the store, alerts on new or escalated
 * findings, and hands new failures to the remediator.
 */
function createScanner({ rules, clients, config, store, notifier, remediator, logger, sleep }) {
  let running = null;

  function contextFor(region) {
    return { clients, config, region, sleep };
  }

  async function runRule(rule, region, target) {
    try {
      return await rule.run(contextFor(region), target);
    } catch (err) {
      // Rules handle AWS errors themselves; this is a last-resort guard
      logger.error({ ruleId: rule.id, region, err: err.message }, 'rule crashed');
      return [];
    }
  }

  async function handle(source, findings, opts) {
    const delta = store.apply(source, findings, opts);
    const toAlert = [...delta.added, ...delta.escalated];
    if (toAlert.length) {
      await notifier.notify(toAlert);
      await remediator.remediate(delta.added);
    }
    return delta;
  }

  async function fullSweep(trigger) {
    const started = Date.now();
    logger.info({ trigger, rules: rules.length, regions: config.scanRegions }, 'scan started');
    let total = 0;

    for (const rule of rules) {
      const regions = rule.global ? [config.scanRegions[0]] : config.scanRegions;
      const findings = [];
      for (const region of regions) findings.push(...(await runRule(rule, region, undefined)));

      // A rule whose only output is ERROR could not see anything: keep old data
      const sawSomething = findings.some((f) => f.status !== 'ERROR');
      await handle(rule.id, findings, { full: sawSomething });
      total += findings.length;
    }

    const durationMs = Date.now() - started;
    store.markScan({ trigger, durationMs, evaluated: total });
    logger.info({ trigger, durationMs, evaluated: total, ...store.summary() }, 'scan finished');
    return store.summary();
  }

  return {
    isRunning: () => running !== null,

    /** Full sweep. Returns null if one is already in progress. */
    async scan(trigger = 'manual') {
      if (running) return null;
      running = fullSweep(trigger).finally(() => {
        running = null;
      });
      return running;
    },

    /** Targeted re-check for rules that listen to this event name. */
    async scanForEvent({ eventName, region, resourceIds }) {
      const matched = rules.filter((r) => r.triggers.includes(eventName));
      for (const rule of matched) {
        const findings = await runRule(rule, region || config.scanRegions[0], { resourceIds });
        await handle(rule.id, findings, { full: false });
      }
      logger.info({ eventName, region, rules: matched.map((r) => r.id) }, 'event scan finished');
      return matched.map((r) => r.id);
    },
  };
}

module.exports = { createScanner };
