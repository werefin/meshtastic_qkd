async function refresh() {
  try {
    const status = await (await fetch('/api/status')).json();
    document.getElementById('keyId').textContent = status.active_key_id || '(none yet)';
    document.getElementById('keyAge').textContent = status.has_active_key
      ? Math.round(status.key_age_seconds) + 's'
      : '-';
    document.getElementById('lastReceived').textContent = status.last_received
      ? status.last_received + '  (' + Math.round(status.last_received_seconds_ago) + 's ago)'
      : '(none yet)';

    const history = await (await fetch('/api/history')).json();
    const hBody = document.querySelector('#historyTable tbody');
    hBody.innerHTML = '';
    (history || []).slice().reverse().forEach(h => {
      const tr = document.createElement('tr');
      tr.innerHTML = `<td>${h.key_id}</td><td>${h.created_at}</td><td>${h.rotated_at}</td>`;
      hBody.appendChild(tr);
    });

    const log = await (await fetch('/api/log')).json();
    const lBody = document.querySelector('#logTable tbody');
    lBody.innerHTML = '';
    (log || []).slice().reverse().forEach(e => {
      const tr = document.createElement('tr');
      tr.innerHTML = `<td>${e.timestamp}</td><td>${e.type}</td><td>${e.detail}</td>`;
      lBody.appendChild(tr);
    });

    document.getElementById('err').textContent = '';
  } catch (e) {
    document.getElementById('err').textContent = 'Error refreshing: ' + e;
  }
}

document.getElementById('rotateBtn').addEventListener('click', async () => {
  try {
    const r = await fetch('/api/rotate', { method: 'POST' });
    if (!r.ok) throw new Error(await r.text());
    refresh();
  } catch (e) {
    document.getElementById('err').textContent = 'Rotate failed: ' + e;
  }
});

document.getElementById('sendBtn').addEventListener('click', async () => {
  const text = document.getElementById('msgInput').value;
  const link = document.getElementById('linkSelect').value;
  try {
    const r = await fetch('/api/send', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ link, text })
    });
    if (!r.ok) throw new Error(await r.text());
    document.getElementById('msgInput').value = '';
    refresh();
  } catch (e) {
    document.getElementById('err').textContent = 'Send failed: ' + e;
  }
});

refresh();
setInterval(refresh, 3000);
