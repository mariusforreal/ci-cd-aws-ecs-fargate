(function () {
  'use strict';

  var TOKEN_KEY = 'auditor-token';
  var pollTimer = null;

  function $(id) {
    return document.getElementById(id);
  }

  function token() {
    return sessionStorage.getItem(TOKEN_KEY) || '';
  }

  function setStatus(text) {
    $('status').textContent = text;
  }

  // All data goes in through textContent, never innerHTML, so finding text
  // (bucket names etc.) cannot inject markup.
  function cell(text, className) {
    var td = document.createElement('td');
    td.textContent = text;
    if (className) td.className = className;
    return td;
  }

  function api(path, options) {
    var opts = options || {};
    opts.headers = { Authorization: 'Bearer ' + token() };
    return fetch(path, opts);
  }

  function render(data) {
    var s = data.summary;
    $('score').textContent = s.score === null ? 'n/a' : s.score + '%';
    $('passed').textContent = s.passed;
    $('failed').textContent = s.failed;
    $('errors').textContent = s.errors;
    ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].forEach(function (sev) {
      $('sev-' + sev).textContent = s.bySeverity[sev];
    });
    $('last-scan').textContent = s.lastScan
      ? 'Last scan: ' + new Date(s.lastScan.at).toLocaleString() + ' (' + s.lastScan.trigger + ')'
      : 'No scan has finished yet.';

    var body = $('findings');
    body.textContent = '';
    if (data.findings.length === 0) {
      var tr = document.createElement('tr');
      var td = cell(s.lastScan ? 'No drift found.' : 'Waiting for the first scan.');
      td.colSpan = 6;
      tr.appendChild(td);
      body.appendChild(tr);
    }
    data.findings.forEach(function (f) {
      var row = document.createElement('tr');
      row.appendChild(cell(f.severity, 'sev ' + f.severity));
      row.appendChild(cell(f.ruleId));
      row.appendChild(cell(f.resourceId));
      row.appendChild(cell(f.region));
      row.appendChild(cell(f.complianceFramework.join(', ')));
      row.appendChild(cell(f.description + (f.remediationHint ? ' Fix: ' + f.remediationHint : '')));
      body.appendChild(row);
    });
    $('scan').disabled = data.scanning;
    setStatus(data.scanning ? 'Scan in progress...' : 'Up to date.');
  }

  function load() {
    if (!token()) return Promise.resolve();
    return api('/api/findings')
      .then(function (res) {
        if (res.status === 401) throw new Error('Token rejected.');
        if (res.status === 503) throw new Error('The server has no API_TOKEN configured.');
        if (!res.ok) throw new Error('Request failed (' + res.status + ').');
        return res.json();
      })
      .then(render)
      .catch(function (err) {
        setStatus(err.message);
      });
  }

  function triggerScan() {
    setStatus('Starting scan...');
    api('/api/scan', { method: 'POST' })
      .then(function (res) {
        if (res.status === 409) return setStatus('A scan is already running.');
        if (res.status === 401) return setStatus('Token rejected.');
        if (!res.ok) return setStatus('Could not start scan (' + res.status + ').');
        setStatus('Scan started.');
        return load();
      })
      .catch(function () {
        setStatus('Could not reach the server.');
      });
  }

  $('save-token').addEventListener('click', function () {
    sessionStorage.setItem(TOKEN_KEY, $('token').value.trim());
    $('token').value = '';
    load();
  });
  $('scan').addEventListener('click', triggerScan);

  load();
  pollTimer = setInterval(load, 15000);
  window.addEventListener('beforeunload', function () {
    clearInterval(pollTimer);
  });
})();
