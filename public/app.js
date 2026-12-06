import { ChatClient } from '/protocol/client.js';
import { Party } from '/protocol/session.js';
import { loadParty, saveParty } from './store.js';

const $ = (id) => document.getElementById(id);
const el = (tag, cls, text) => {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text !== undefined) e.textContent = text; // never innerHTML: all text is untrusted
  return e;
};

let client = null;
let me = null;
let peer = null;
const history = new Map(); // peer -> [{dir, text, ts, note}]
const unread = new Map();
let lastEnvelope = null;

function log(text) {
  $('log').prepend(el('li', null, `${new Date().toLocaleTimeString()}  ${text}`));
  while ($('log').children.length > 60) $('log').lastChild.remove();
}

function addHistory(p, item) {
  if (!history.has(p)) history.set(p, []);
  history.get(p).push(item);
  if (p !== peer && item.dir === 'in') unread.set(p, (unread.get(p) || 0) + 1);
}

function renderUsers() {
  const ul = $('users');
  ul.replaceChildren();
  for (const u of client.users) {
    if (u.user === me) continue;
    const li = el('li', u.user === peer ? 'active' : '');
    li.append(el('span', u.online ? 'dot on' : 'dot', ''), el('span', null, u.user));
    const n = unread.get(u.user);
    if (n) li.append(el('span', 'badge', String(n)));
    li.onclick = () => selectPeer(u.user);
    ul.append(li);
  }
  if (ul.children.length === 0) ul.append(el('li', 'muted', 'No one else yet'));
}

function renderMessages() {
  const ol = $('messages');
  ol.replaceChildren();
  for (const m of history.get(peer) || []) {
    const li = el('li', `msg ${m.dir}`);
    li.append(el('div', 'text', m.text));
    li.append(el('div', 'meta', `${new Date(m.ts).toLocaleTimeString()}${m.note ? '  ' + m.note : ''}`));
    ol.append(li);
  }
  ol.scrollTop = ol.scrollHeight;
}

async function renderInspector() {
  $('envelope').textContent = lastEnvelope ? JSON.stringify(lastEnvelope, null, 2) : 'none yet';
  if (!peer) return;
  // Await first, then touch the DOM in one go, so overlapping calls cannot interleave.
  const safety = await client.party.safetyNumberWith(peer);
  const d = client.party.describe(peer);
  const dl = $('state');
  dl.replaceChildren();
  $('safety').textContent = safety || 'no session yet';
  const rows = d ? [
    ['Sending ratchet key', d.sendingKey.slice(0, 12) + '...'],
    ['Receiving ratchet key', d.receivingKey ? d.receivingKey.slice(0, 12) + '...' : 'none yet'],
    ['Messages sent in chain', d.sent],
    ['Messages received in chain', d.received],
    ['Previous chain length', d.previousChain],
    ['Stored skipped keys', d.skippedKeys],
    ['Sending X3DH header', d.pendingPrekeyHeader ? 'yes (no reply yet)' : 'no'],
    ['Session records', d.sessions],
  ] : [['Session', 'none yet']];
  for (const [k, v] of rows) dl.append(el('dt', null, k), el('dd', 'mono', String(v)));
}

function selectPeer(p) {
  peer = p;
  unread.delete(p);
  $('peer-name').textContent = p;
  $('peer-name').className = '';
  $('text').disabled = false;
  $('send').disabled = false;
  $('banner').hidden = true;
  renderUsers();
  renderMessages();
  renderInspector();
  $('text').focus();
}

function banner(text) {
  $('banner').textContent = text;
  $('banner').hidden = false;
}

async function login(user) {
  const snap = await loadParty(user);
  const party = snap ? Party.restore(snap) : await Party.create();
  const proto = location.protocol === 'https:' ? 'wss:' : 'ws:';
  client = new ChatClient({ url: `${proto}//${location.host}/ws`, user, party });
  client.on('state', () => saveParty(user, party.snapshot()).catch(() => {}));
  client.on('users', renderUsers);
  client.on('presence', (p) => {
    const u = client.users.find((x) => x.user === p.user);
    if (u) u.online = p.online;
    renderUsers();
  });
  client.on('message', (m) => {
    addHistory(m.from, { dir: 'in', text: m.text ?? '[binary message]', ts: m.ts });
    lastEnvelope = m.env;
    log(`decrypted message from ${m.from}${m.env.pre ? ' (carries X3DH header)' : ''}`);
    if (!client.users.some((u) => u.user === m.from)) client.users.push({ user: m.from, online: true });
    renderUsers();
    if (m.from === peer) { renderMessages(); renderInspector(); }
  });
  client.on('sent', (s) => {
    lastEnvelope = s.env;
    log(`sent ${s.env.c.length} chars of ciphertext to ${s.to}${s.queued ? ' (queued, recipient offline)' : ''}`);
    renderInspector();
  });
  client.on('decrypt_error', (e) => {
    log(`REJECTED message from ${e.from}: ${e.code}`);
    if (e.code === 'identity_changed') banner(`Warning: ${e.from}'s identity key changed. Their messages were rejected. Verify the safety number before trusting this contact.`);
    else banner(`A message from ${e.from} could not be decrypted (${e.code}).`);
  });
  client.on('close', () => banner('Disconnected from the server. Reload the page to reconnect.'));
  await client.connect();
  me = user;
  log(snap ? 'restored identity and sessions from this browser' : 'generated new identity keys, signed prekey and 20 one-time prekeys');
  log('authenticated to the server by signing its challenge');
}

$('login-form').onsubmit = async (e) => {
  e.preventDefault();
  const user = $('username').value.trim().toLowerCase();
  $('login-error').hidden = true;
  try {
    await login(user);
    $('me').textContent = user;
    $('login').hidden = true;
    $('app').hidden = false;
    renderUsers();
  } catch (err) {
    const msg = {
      name_taken: 'That username is registered to another identity key.',
      bad_name: 'Use 3 to 20 characters: a-z, 0-9 or _.',
    }[err.message];
    $('login-error').textContent = msg || `Could not connect: ${err.message}. This app needs a browser with X25519 and Ed25519 in WebCrypto (recent Chrome, Edge, Firefox or Safari).`;
    $('login-error').hidden = false;
  }
};

$('composer').onsubmit = async (e) => {
  e.preventDefault();
  const text = $('text').value;
  if (!text || !peer) return;
  $('text').value = '';
  const target = peer;
  const had = client.party.hasSession(target);
  try {
    await client.sendText(target, text);
    if (!had) log(`fetched ${target}'s prekey bundle, verified its signature and ran X3DH`);
    addHistory(target, { dir: 'out', text, ts: Date.now() });
  } catch (err) {
    addHistory(target, { dir: 'out', text, ts: Date.now(), note: `not sent: ${err.code || err.message}` });
    if (err.code === 'identity_changed') banner(`Warning: ${target}'s identity key changed. Sending was blocked.`);
  }
  if (target === peer) { renderMessages(); renderInspector(); }
};
