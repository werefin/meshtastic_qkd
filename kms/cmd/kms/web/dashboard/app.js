// row builds a table row from values set as text, never as markup, so received message content cannot inject script into the dashboard
function row(values) {
  const tr = document.createElement('tr');
  for (const v of values) {
    const td = document.createElement('td');
    td.textContent = v == null ? '' : String(v);
    tr.appendChild(td);
  }
  return tr;
}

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
    hBody.replaceChildren();
    (history || []).slice().reverse().forEach(h => {
      hBody.appendChild(row([h.key_id, h.created_at, h.rotated_at]));
    });

    const log = await (await fetch('/api/log')).json();
    const lBody = document.querySelector('#logTable tbody');
    lBody.replaceChildren();
    (log || []).slice().reverse().forEach(e => {
      lBody.appendChild(row([e.timestamp, e.type, e.detail]));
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
