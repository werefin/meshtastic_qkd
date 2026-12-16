// Meshtastic QKD web interface: one page, plain DOM, every value from the Pi is set as text, never as HTML
"use strict";

const $ = id => document.getElementById(id);
const HEADERS = { "Content-Type": "application/json", "X-QKD-UI": "1" };
let skew = 0, view = null, signed = false, firstMode = false;
let listenCtl = null, logsCtl = null, logsPaused = false, watchCtl = null;
const seen = new Set();

class SignedOut extends Error {}

// call is a plain JSON request: session, sign-in, password
async function call(path, body) {
  const r = await fetch("/api/" + path, { method: "POST", headers: HEADERS, body: JSON.stringify(body || {}), cache: "no-store" });
  let d = {};
  try { d = await r.json(); } catch (_) { /* empty answer */ }
  if (r.status === 401 && !["login", "first", "password"].includes(path)) { signedOut(); throw new SignedOut(d.error || "signed out"); }
  if (!r.ok) throw new Error(d.error || "HTTP " + r.status);
  return d;
}

// op runs a request on the Pi and streams its events: output lines, data, then the end
async function op(name, body, h = {}) {
  const r = await fetch("/api/" + name, { method: "POST", headers: HEADERS, body: JSON.stringify(body || {}), cache: "no-store", signal: h.signal });
  if (r.status === 401) { signedOut(); throw new SignedOut("signed out"); }
  if (!r.ok) { let d = {}; try { d = await r.json(); } catch (_) { /* none */ } throw new Error(d.error || "HTTP " + r.status); }
  const reader = r.body.getReader(), dec = new TextDecoder();
  let buf = "", end = null;
  for (;;) {
    const { value, done } = await reader.read();
    if (done) break;
    buf += dec.decode(value, { stream: true });
    let i;
    while ((i = buf.indexOf("\n")) >= 0) {
      const line = buf.slice(0, i);
      buf = buf.slice(i + 1);
      if (!line.trim()) continue;
      const ev = JSON.parse(line);
      if (ev.line !== undefined && h.line) h.line(ev.line);
      if (ev.data !== undefined && h.data) h.data(ev.data);
      if (ev.done) end = ev;
    }
  }
  if (!end) throw new Error("connection closed early");
  if (!end.ok) throw new Error(end.err || "failed");
  return end;
}

async function opData(name, body) {
  let d = null;
  await op(name, body, { data: x => { d = x; } });
  return d;
}

// time, with the Pi's clock as reference
const now = () => Date.now() + skew;
const sleep = ms => new Promise(r => setTimeout(r, ms));
function dur(s) {
  s = Math.max(0, Math.round(s));
  if (s < 60) return s + "s";
  const m = Math.floor(s / 60);
  return m < 60 ? m + "m " + (s % 60) + "s" : Math.floor(m / 60) + "h " + (m % 60) + "m";
}
const clock = s => { s = Math.max(0, Math.round(s)); return Math.floor(s / 60) + ":" + String(s % 60).padStart(2, "0"); };
const ago = t => t ? dur((now() - new Date(t)) / 1000) + " ago" : "never";
const at = t => t ? new Date(t).toLocaleTimeString() : "";
function parseDur(s) {
  let total = 0;
  for (const m of String(s || "").matchAll(/(\d+(?:\.\d+)?)(ms|h|m|s)/g)) total += +m[1] * { ms: .001, s: 1, m: 60, h: 3600 }[m[2]];
  return total;
}

// DOM helpers: text only
function node(tag, cls, text) {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text !== undefined) e.textContent = text;
  return e;
}
function rows(id, list) {
  const dl = $(id);
  dl.textContent = "";
  for (const [k, v, cls] of list) {
    if (v === undefined || v === null || v === "") continue;
    dl.append(node("dt", "", k), node("dd", cls || "", String(v)));
  }
}
function notes(id, list) {
  const box = $(id);
  box.textContent = "";
  for (const [cls, t] of list) box.append(node("div", "note " + cls, t));
}
function say(id, text, good) {
  const e = $(id);
  e.hidden = !text;
  e.className = "msg " + (good ? "good" : "bad");
  e.textContent = text || "";
}
function lineClass(t) {
  if (/\[OK|\bOK\b|all good/i.test(t)) return "ok";
  if (/\[WARN|\bWARN\b|warning/i.test(t)) return "warn";
  if (/\[FAIL|\[ERR|\bERROR\b|failed|refused|denied/i.test(t)) return "bad";
  return "";
}
function output(id) {
  const el = $(id);
  return {
    clear() { el.textContent = ""; el.hidden = false; },
    line(t, cls) {
      el.append(node("span", cls === undefined ? lineClass(t) : cls, t + "\n"));
      while (el.childNodes.length > 1500) el.firstChild.remove();
      el.scrollTop = el.scrollHeight;
    },
  };
}

// run streams an operation into an output block, its button stays disabled until it ends
async function run(outId, name, body, btn, h = {}) {
  const o = output(outId);
  o.clear();
  if (btn) btn.disabled = true;
  try {
    await op(name, body, { line: l => o.line(l), data: h.data });
    o.line(h.ok || "Done", "end");
    return true;
  } catch (e) {
    if (!(e instanceof SignedOut)) o.line(e.message, "bad");
    return false;
  } finally {
    if (btn) btn.disabled = false;
  }
}

// bytes travel as base64, which is how the Pi's JSON carries them
function b64(bytes) {
  let s = "";
  for (let i = 0; i < bytes.length; i += 0x8000) s += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
  return btoa(s);
}
const textB64 = s => b64(new TextEncoder().encode(s));
async function readFiles(input) {
  const files = [...input.files];
  if (files.reduce((n, f) => n + f.size, 0) > 2 << 20) throw new Error("Files too large");
  return Promise.all(files.map(async f => ({ name: f.name, data: b64(new Uint8Array(await f.arrayBuffer())) })));
}
const hasP12 = input => [...input.files].some(f => /\.(p12|pfx)$/i.test(f.name));

// sign-in
function showSignin(first, err) {
  signed = false;
  stopStreams();
  $("app").hidden = $("svc").hidden = true;
  $("signin-form").hidden = false;
  firstMode = first;
  $("code-row").hidden = $("repeat-row").hidden = !first;
  $("si-code").required = $("si-pass2").required = first;
  $("si-pass").autocomplete = first ? "new-password" : "current-password";
  $("signin-hint").textContent = first ? "First sign-in: code from sudo qkdkms ui, then a new password" : "";
  say("si-err", err);
  (first ? $("si-code") : $("si-pass")).focus();
}

async function signedOut() {
  if (!signed) return;
  signed = false;
  let first = false;
  try { first = (await call("session")).first; } catch (_) { /* keep false */ }
  showSignin(first, "Session ended");
}

function signedIn() {
  signed = true;
  $("signin-form").hidden = true;
  $("app").hidden = $("svc").hidden = false;
  poll();
  listen();
  loadSetup();
  loadCerts();
  loadRadios();
}

$("signin-form").addEventListener("submit", async e => {
  e.preventDefault();
  const pass = $("si-pass").value;
  try {
    if (firstMode) {
      if (pass !== $("si-pass2").value) throw new Error("Passwords differ");
      await call("first", { code: $("si-code").value, password: pass });
    } else {
      await call("login", { password: pass });
    }
    $("si-pass").value = $("si-pass2").value = $("si-code").value = "";
    say("si-err", "");
    signedIn();
  } catch (err) {
    say("si-err", err.message);
  }
});
$("logout").addEventListener("click", async () => {
  try { await call("logout"); } catch (_) { /* gone anyway */ }
  showSignin(false);
});

// status: one stream from the Pi while the tab is visible, closed when hidden; countdown ticks locally
async function poll() {
  if (!signed || document.hidden || watchCtl) return;
  watchCtl = new AbortController();
  try {
    await op("watch", {}, { signal: watchCtl.signal, data: render });
  } catch (e) { /* closed, hidden or signed out */ }
  watchCtl = null;
  if (signed && !document.hidden) setTimeout(poll, 3000);
}
document.addEventListener("visibilitychange", () => {
  if (document.hidden) { if (watchCtl) watchCtl.abort(); } else if (signed) poll();
});

function state(v) {
  const st = v.status || {};
  if (!v.configured) return { head: "Not set up", detail: v.config_error || "", cls: "warn" };
  if (v.service !== "active") return { head: v.service === "failed" ? "Service failed" : "Service stopped", detail: "", cls: "bad" };
  if (st.parked) return { head: "Radio parked", detail: "no fresh key in time", cls: "bad" };
  if (!st.epoch) return { head: "Waiting for the first key", detail: st.last_error || "", cls: "warn" };
  const interval = parseDur(v.interval) || 120;
  if (st.last_ok && (now() - new Date(st.last_ok)) / 1000 > 2.2 * interval) return { head: "Rotation late", detail: st.last_error || "", cls: "warn" };
  return { head: "Keys flowing", detail: "", cls: "ok" };
}

function render(v) {
  if (!v) return;
  const firstView = !view;
  view = v;
  if (v.now) skew = new Date(v.now) - Date.now();
  const st = v.status || {}, s = state(v), radio = st.radio || {}, peer = st.peer || {};
  $("host").textContent = v.host || "";
  $("svc-dot").className = "dot " + (v.service === "active" ? "ok" : v.configured ? "bad" : "warn");
  $("svc-label").textContent = !v.configured ? "not set up" : v.service === "active" ? (v.role || "") + ", running" : "service " + v.service;
  $("st-dot").className = "dot big " + s.cls;
  $("st-head").textContent = s.head;
  $("st-detail").textContent = s.detail;
  rows("ir-rot", [
    ["Role", v.role], ["Interval", v.interval], ["Epoch", st.epoch || undefined],
    ["Rotations", st.rotations !== undefined ? st.rotations + (st.failures ? ", " + st.failures + " failed" : "") : undefined],
    ["Last rotation", st.last_ok ? ago(st.last_ok) : undefined], ["Error", st.last_error, "bad"],
  ]);
  $("peer-title").textContent = v.role === "bench" ? "Second radio" : "Other Pi";
  rows("ir-peer", [
    ["Radio", peer.node || (v.configured ? "not heard" : undefined)], ["Last heard", peer.last_heard ? ago(peer.last_heard) : undefined],
    ["Keys", peer.in_step ? "in step" : undefined, "ok"],
  ]);
  const buffer = st.kms ? (st.kms.stored_keys < 0 ? "-" : st.kms.stored_keys) : undefined;
  rows("ir-box", [["Protocol", v.protocol], ["Key buffer", buffer], ["Error", st.kms && st.kms.last_error, "bad"]]);
  rows("ir-radio", [
    ["Node", radio.node], ["LoRa", radio.region ? radio.region + " " + (radio.preset || "") : undefined],
    ["Key storage", radio.storage ? (radio.storage === "ram" ? "RAM only" : radio.storage) : undefined, radio.storage === "ram" ? "ok" : "warn"],
  ]);
  notes("radio-notes", [...(radio.problems || []).map(p => ["bad", p]), ...(radio.warnings || []).map(w => ["warn", w])]);
  if (firstView) {
    if (!v.configured) $("setup-box").open = true; // a Pi not set up yet opens on its setup
    if (v.interval) $("interval-val").value = v.interval;
  }
  tick();
}

// tick moves the countdown every second without asking the Pi
function tick() {
  if (!view) return;
  const st = view.status || {}, interval = parseDur(view.interval) || 120;
  let label = "Next key", value = "-", frac = 0;
  if (view.configured && view.service === "active" && st.epoch) {
    if (view.role === "master" && st.next_rotation) {
      const left = (new Date(st.next_rotation) - now()) / 1000;
      value = left > 0 ? clock(left) : "now";
      frac = 1 - Math.max(0, left) / interval;
    } else if (st.activated_at) {
      const age = (now() - new Date(st.activated_at)) / 1000;
      label = "Key age";
      value = clock(age);
      frac = age / interval;
    }
  }
  $("cd-label").textContent = label;
  $("cd-value").textContent = value;
  $("cd-bar").style.width = Math.min(100, Math.max(0, frac * 100)) + "%";
}
setInterval(tick, 1000);

// messages: one stream while signed in, picked up again after any break
async function listen() {
  while (signed) {
    listenCtl = new AbortController();
    try {
      await op("listen", {}, { signal: listenCtl.signal, data: m => addMessage(m, false) });
    } catch (e) {
      if (e instanceof SignedOut) return;
    }
    if (signed) await sleep(10000);
  }
}

function addMessage(m, mine) {
  const id = [m.at, m.from, m.epoch, m.text].join("|");
  if (seen.has(id)) return;
  seen.add(id);
  const list = $("chat-list");
  const empty = list.querySelector(".empty");
  if (empty) empty.remove();
  const channel = m.layer === "channel";
  const li = node("li", "bubble" + (mine ? " mine" : "") + (channel ? " channel" : ""), m.text);
  li.append(node("span", "", at(m.at) + (channel ? ", channel" : "") + (!mine && m.from ? ", " + m.from : "")));
  list.append(li);
  list.scrollTop = list.scrollHeight;
}

$("chat-form").addEventListener("submit", async e => {
  e.preventDefault();
  const text = $("chat-text").value.trim();
  if (!text) return;
  const btn = e.submitter;
  btn.disabled = true;
  try {
    const layer = $("chat-layer").value;
    const d = await opData("send", { text, flag: layer === "channel" });
    addMessage({ text, epoch: d.epoch, at: new Date(now()).toISOString(), layer }, true);
    $("chat-text").value = "";
    say("chat-err", "");
  } catch (err) {
    if (!(err instanceof SignedOut)) say("chat-err", err.message);
  } finally {
    btn.disabled = false;
  }
});

// setup
async function loadSetup() {
  try {
    const v = await opData("setup-info");
    const f = v.form;
    for (const r of document.querySelectorAll("input[name=role]")) r.checked = r.value === f.role;
    $("f-protocol").value = f.protocol || "etsi014";
    $("f-kms").value = f.kms || "";
    $("f-local").value = f.local_sae || "";
    $("f-remote").value = f.remote_sae || "";
    options("f-keysport", [["", "none"], ...(v.interfaces || []).map(i => [i, i])], f.keysport);
    $("f-ip").value = f.ip || "";
    $("f-firewall").checked = f.firewall;
    $("f-interval").value = f.interval || "2m";
    $("f-maxage").value = f.max_key_age || "";
    options("f-device", [["auto", "auto"], ...(v.radios || []).map(r => [r, r.split("/").pop()])], f.device || "auto");
    options("f-device2", (v.radios || []).map(r => [r, r.split("/").pop()]).concat([["", "none"]]), f.device2 || "");
    benchFields();
    $("f-channel").value = f.channel;
    $("f-control").value = f.control;
    $("f-hops").value = f.hop_limit;
    $("f-peer").value = f.peer || "";
    $("f-pairing").querySelector("option[value=keep]").hidden = !v.pairing_set;
    $("f-pairing").value = v.pairing_set ? "keep" : "none";
    $("f-secret-row").hidden = true;
    $("f-pq").checked = f.require_pq;
    $("f-app").checked = f.app_layer;
  } catch (e) {
    if (!(e instanceof SignedOut)) say("setup-err", e.message);
  }
}

function options(id, list, value) {
  const sel = $(id);
  sel.textContent = "";
  if (value && !list.some(([v]) => v === value)) list.push([value, value]);
  for (const [v, label] of list) { const o = node("option", "", label); o.value = v; sel.append(o); }
  sel.value = value || list[0][0];
}

// a file field names what is chosen, or else what is installed; the box and its button open the picker
let installed = "";
for (const f of document.querySelectorAll(".file")) f.addEventListener("click", () => f.querySelector("input").click());
function showFiles(input, nameId, empty) {
  const names = [...$(input).files].map(f => f.name).join(", ");
  $(nameId).textContent = names || empty;
  $(nameId).classList.toggle("none", !names);
}
// bench drives two radios from this Pi: both must be picked by name
function benchFields() {
  const bench = (document.querySelector("input[name=role]:checked") || {}).value === "bench";
  $("f-device2-row").hidden = !bench;
}
for (const r of document.querySelectorAll("input[name=role]")) r.addEventListener("change", benchFields);

$("f-files").addEventListener("change", () => {
  $("f-p12-row").hidden = !hasP12($("f-files"));
  showFiles("f-files", "f-files-name", installed);
});
$("chat-layer").addEventListener("change", () => {
  $("chat-text").maxLength = $("chat-layer").value === "channel" ? 200 : 180;
});
$("f-pairing").addEventListener("change", () => { $("f-secret-row").hidden = $("f-pairing").value !== "set"; });

$("setup-form").addEventListener("submit", async e => {
  e.preventDefault();
  say("setup-err", "");
  const role = document.querySelector("input[name=role]:checked");
  let files = [];
  try {
    if (!role) throw new Error("Choose master, slave or bench");
    if (role.value === "bench" && ($("f-device").value === "auto" || !$("f-device2").value || $("f-device").value === $("f-device2").value)) {
      throw new Error("Bench: pick two different radios");
    }
    files = await readFiles($("f-files"));
    if (hasP12($("f-files")) && !$("f-p12").value) throw new Error("Bundle password missing");
  } catch (err) {
    say("setup-err", err.message);
    return;
  }
  const form = {
    role: role.value, protocol: $("f-protocol").value, kms: $("f-kms").value.trim(),
    local_sae: $("f-local").value.trim(), remote_sae: $("f-remote").value.trim(),
    interval: $("f-interval").value.trim() || "2m", max_key_age: $("f-maxage").value.trim(),
    require_pq: $("f-pq").checked, app_layer: $("f-app").checked, device: $("f-device").value, device2: $("f-device2").value,
    channel: +$("f-channel").value || 0, control: Number($("f-control").value || 1), hop_limit: +$("f-hops").value || 0,
    keysport: $("f-keysport").value, ip: $("f-ip").value.trim(), firewall: $("f-firewall").checked,
    peer: $("f-peer").value.trim(), pairing: $("f-pairing").value,
  };
  if (form.pairing === "set") form.pairing_secret = textB64($("f-secret").value.trim());
  const body = { setup: form, files };
  if (hasP12($("f-files"))) body.secret = textB64($("f-p12").value);
  const ok = await run("setup-out", "setup", body, $("setup-go"), { ok: "Applied" });
  $("f-p12").value = $("f-secret").value = "";
  $("f-files").value = "";
  $("f-p12-row").hidden = true;
  showFiles("f-files", "f-files-name", installed);
  if (ok) { loadSetup(); loadCerts(); poll(); }
});

// certificates
async function loadCerts() {
  try {
    const c = await opData("certs-show");
    const cl = c.client;
    rows("ir-certs", [
      ["This Pi", cl ? cl.subject : "none"], ["Issuer", cl && cl.issuer], ["Until", cl && cl.not_after],
      ["SHA-256", cl && cl.sha256, "mono"], ["CAs", c.cas],
    ]);
    notes("cert-notes", [...(c.client_error ? [["warn", c.client_error]] : []), ...((cl && cl.warnings) || []).map(w => ["warn", w])]);
    installed = cl ? cl.subject + ", until " + cl.not_after : "None installed";
    keyExists = !!c.key_mode;
    showFiles("f-files", "f-files-name", installed);
  } catch (e) { /* signed out or not set up yet */ }
}

$("trust-fetch").addEventListener("click", async e => {
  const box = $("chain");
  box.textContent = "";
  e.target.disabled = true;
  try {
    const d = await opData("certs-fetch");
    d.chain.forEach((c, i) => {
      const item = node("div", "chain-item");
      item.append(node("div", "", c.subject), node("div", "fp", c.sha256));
      if (i === d.chain.length - 1) {
        const b = node("button", "", "Trust");
        b.addEventListener("click", async () => {
          if (!confirm("Trust " + c.subject + "? Its SHA-256 must match the box.")) return;
          await run("certs-out", "certs-trust", { value: c.sha256 }, b, { ok: "Trusted" });
          loadCerts();
        });
        item.append(b);
      }
      box.append(item);
    });
  } catch (err) {
    if (!(err instanceof SignedOut)) box.append(node("div", "note bad", err.message));
  } finally {
    e.target.disabled = false;
  }
});

$("imp-files").addEventListener("change", () => {
  $("imp-pass-row").hidden = !hasP12($("imp-files"));
  showFiles("imp-files", "imp-files-name", "No files");
});
$("import-form").addEventListener("submit", async e => {
  e.preventDefault();
  let files;
  try {
    files = await readFiles($("imp-files"));
  } catch (err) {
    const o = output("certs-out");
    o.clear();
    o.line(err.message, "bad");
    return;
  }
  const body = { files };
  if (hasP12($("imp-files"))) body.secret = textB64($("imp-pass").value);
  await run("certs-out", "certs-import", body, e.submitter, { ok: "Imported" });
  $("imp-pass").value = "";
  $("imp-files").value = "";
  $("imp-pass-row").hidden = true;
  showFiles("imp-files", "imp-files-name", "No files");
  loadCerts();
});

let csr = "", keyExists = false;
$("csr-go").addEventListener("click", async e => {
  if (keyExists && !confirm("Replace the private key on this Pi? Its current certificate stops working.")) return;
  const ok = await run("certs-out", "certs-request", { flag: keyExists }, e.target,
    { ok: "Ready", data: d => { csr = d.csr; } });
  $("csr-text").hidden = $("csr-save").hidden = !ok || !csr;
  $("csr-text").value = csr;
  loadCerts();
});
$("csr-save").addEventListener("click", () => {
  const a = node("a");
  a.href = URL.createObjectURL(new Blob([csr], { type: "application/pkcs10" }));
  a.download = "client.csr";
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
});

// service and radio
for (const b of document.querySelectorAll("[data-svc]")) {
  b.addEventListener("click", async () => { if (await run("tools-out", "service", { value: b.dataset.svc }, b)) poll(); });
}
$("check-go").addEventListener("click", e => run("tools-out", "check", {}, e.target, { ok: "All good" }));
$("interval-form").addEventListener("submit", async e => {
  e.preventDefault();
  if (await run("tools-out", "interval", { value: $("interval-val").value.trim() }, e.submitter, { ok: "Changed" })) poll();
});
async function loadRadios() {
  try {
    const list = (await opData("radios")) || [];
    options("radio-dev", [["auto", "auto"], ...list.map(d => [d, d.split("/").pop()])], "auto");
  } catch (e) { /* signed out */ }
}
$("radio-read").addEventListener("click", async e => {
  e.target.disabled = true;
  try {
    const r = await opData("radio-info", { value: $("radio-dev").value });
    rows("ir-radioinfo", [["Node", r.node], ["Firmware", r.firmware], ["LoRa", r.region + " " + r.preset], ["Channel", r.primary_name],
      ["Bluetooth", r.bluetooth]]);
  } catch (err) {
    if (!(err instanceof SignedOut)) rows("ir-radioinfo", [["Radio", err.message, "bad"]]);
  } finally {
    e.target.disabled = false;
  }
});
$("scrub-go").addEventListener("click", async e => {
  if ($("scrub-confirm").value !== "SCRUB") { $("scrub-confirm").focus(); return; }
  await run("tools-out", "radio-scrub", { value: $("radio-dev").value }, e.target, { ok: "Scrubbed" });
  $("scrub-confirm").value = "";
});

// log: streamed only while its block is open
$("logs-box").addEventListener("toggle", () => { if ($("logs-box").open) startLogs(); else stopLogs(); });
async function startLogs() {
  stopLogs();
  const o = output("logs-out");
  logsCtl = new AbortController();
  try {
    await op("logs", { flag: true }, { signal: logsCtl.signal, line: l => { if (!logsPaused) o.line(l); } });
  } catch (e) {
    if (!(e instanceof SignedOut) && e.name !== "AbortError") o.line(e.message, "bad");
  }
}
function stopLogs() { if (logsCtl) { logsCtl.abort(); logsCtl = null; } }
$("logs-pause").addEventListener("click", e => { logsPaused = !logsPaused; e.target.textContent = logsPaused ? "Resume" : "Pause"; });
$("logs-clear").addEventListener("click", () => { $("logs-out").textContent = ""; });
function stopStreams() {
  stopLogs();
  if (listenCtl) { listenCtl.abort(); listenCtl = null; }
  if (watchCtl) watchCtl.abort();
}

// password
$("pw-form").addEventListener("submit", async e => {
  e.preventDefault();
  try {
    if ($("pw-new").value !== $("pw-new2").value) throw new Error("Passwords differ");
    await call("password", { old: $("pw-old").value, password: $("pw-new").value });
    say("pw-msg", "Changed", true);
  } catch (err) {
    say("pw-msg", err.message);
  } finally {
    $("pw-old").value = $("pw-new").value = $("pw-new2").value = "";
  }
});

// a link such as https://pi/#setup opens that block
function openFromHash() {
  const d = $(location.hash.slice(1) + "-box");
  if (d && d.tagName === "DETAILS") { d.open = true; d.scrollIntoView(); }
}
window.addEventListener("hashchange", openFromHash);

(async () => {
  try {
    const s = await call("session");
    if (s.signed_in) { signedIn(); openFromHash(); } else showSignin(s.first);
  } catch (e) {
    showSignin(false, e.message);
  }
})();
