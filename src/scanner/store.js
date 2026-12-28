'use strict';

const { SEVERITY_RANK, STATUS } = require('../rules/finding');

/**
 * In-memory findings store keyed by fingerprint. It is lost on restart, which
 * is why the service scans at startup. The interface is small on purpose so a
 * DynamoDB-backed store can replace it later.
 */
class FindingsStore {
  constructor() {
    this.entries = new Map(); // fingerprint -> { finding, source, firstSeen, lastSeen }
    this.lastScan = null;
  }

  /**
   * Merge findings produced by one rule module.
   * full=true means the rule saw everything, so entries it no longer reports
   * are removed (resource deleted). full=false (targeted) only upserts.
   * Returns { added, escalated, resolved } where added/escalated are FAIL
   * findings that should alert and resolved are FAILs that now pass.
   */
  apply(source, findings, { full = false } = {}) {
    const now = new Date().toISOString();
    const out = { added: [], escalated: [], resolved: [] };
    const seen = new Set();

    for (const f of findings) {
      seen.add(f.fingerprint);
      const prev = this.entries.get(f.fingerprint);

      if (f.status === STATUS.ERROR && prev) {
        // A failed check must not erase a known result; just note it ran
        prev.lastSeen = now;
        continue;
      }

      const wasFail = prev && prev.finding.status === STATUS.FAIL;
      if (f.status === STATUS.FAIL) {
        if (!wasFail) out.added.push(f);
        else if (SEVERITY_RANK[f.severity] > SEVERITY_RANK[prev.finding.severity]) out.escalated.push(f);
      } else if (wasFail && f.status === STATUS.PASS) {
        out.resolved.push(f);
      }

      this.entries.set(f.fingerprint, {
        finding: f,
        source,
        firstSeen: prev ? prev.firstSeen : now,
        lastSeen: now,
      });
    }

    if (full) {
      for (const [fp, e] of this.entries) {
        if (e.source === source && !seen.has(fp)) {
          if (e.finding.status === STATUS.FAIL) out.resolved.push(e.finding);
          this.entries.delete(fp);
        }
      }
    }
    return out;
  }

  markScan(info) {
    this.lastScan = { ...info, at: new Date().toISOString() };
  }

  all() {
    return [...this.entries.values()].map((e) => ({
      ...e.finding,
      firstSeen: e.firstSeen,
      lastSeen: e.lastSeen,
    }));
  }

  /** Drift = FAIL findings, most severe first. */
  active() {
    return this.all()
      .filter((f) => f.status === STATUS.FAIL)
      .sort((a, b) => SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity]);
  }

  summary() {
    const all = this.all();
    const fail = all.filter((f) => f.status === STATUS.FAIL);
    const pass = all.filter((f) => f.status === STATUS.PASS);
    const error = all.filter((f) => f.status === STATUS.ERROR);
    const evaluated = pass.length + fail.length;

    const bySeverity = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
    for (const f of fail) bySeverity[f.severity] += 1;

    return {
      // null (not 100) when nothing has been evaluated, so an empty or
      // blocked scan never looks perfectly compliant
      score: evaluated === 0 ? null : Math.round((pass.length / evaluated) * 100),
      passed: pass.length,
      failed: fail.length,
      errors: error.length,
      bySeverity,
      lastScan: this.lastScan,
    };
  }
}

module.exports = { FindingsStore };
