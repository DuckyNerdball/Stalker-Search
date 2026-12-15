const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const path = require('node:path');
const source = fs.readFileSync(path.join(__dirname, '../companion_extension/content.js'), 'utf8');

test('dashboard clears companion and private permission after runtime disconnects', async () => {
  let installed = true;
  let poll;
  const dataset = {};
  const context = {
    browser: { runtime: { sendMessage: async () => installed
      ? { installed: true, incognitoAllowed: true } : undefined } },
    window: { location: { hostname: '127.0.0.1' } },
    document: { documentElement: { dataset } },
    setInterval: fn => { poll = fn; },
  };
  vm.runInNewContext(source, context);
  await new Promise(setImmediate);
  assert.equal(dataset.stalkerCompanion, 'active');
  assert.equal(dataset.stalkerIncognitoAllowed, 'true');
  installed = false;
  poll();
  await new Promise(setImmediate);
  assert.equal(dataset.stalkerCompanion, undefined);
  assert.equal(dataset.stalkerIncognitoAllowed, undefined);
});

test('heartbeat discovers a session token and supports the dashboard custom port', async () => {
  const requests = [];
  let messageHandler;
  let poll;
  const background = fs.readFileSync(path.join(__dirname, '../companion_extension/background.js'), 'utf8');
  const context = {
    URL,
    browser: {
      runtime: { onMessage: { addListener: fn => { messageHandler = fn; } } },
      extension: { isAllowedIncognitoAccess: async () => true },
    },
    fetch: async (url, options) => {
      requests.push({ url, options });
      return { ok: true, json: async () => ({ token: 'session-token' }) };
    },
    setInterval: fn => { poll = fn; },
  };
  vm.runInNewContext(background, context);
  await new Promise(setImmediate);
  await messageHandler({ action: 'check_incognito_access' }, { url: 'http://127.0.0.1:40152/' });
  await poll();
  const session = requests.find(r => r.url === 'http://127.0.0.1:40152/api/session');
  assert.equal(session.options.headers['X-Stalker-Companion'], '1');
  const heartbeat = requests.find(r => r.url === 'http://127.0.0.1:40152/api/companion_heartbeat');
  assert.equal(heartbeat.options.headers['X-Stalker-Token'], 'session-token');
});
