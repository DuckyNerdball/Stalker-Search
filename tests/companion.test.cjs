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
      tabs: { onRemoved: { addListener() {} } },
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

function backgroundHarness(storage = {}) {
  const calls = { requests: [], closed: [], deleted: [] };
  let handler;
  const background = fs.readFileSync(path.join(__dirname, '../companion_extension/background.js'), 'utf8');
  vm.runInNewContext(background, {
    URL, URLSearchParams, TextEncoder, crypto: require("node:crypto").webcrypto, setInterval() {},
    browser: {
      runtime: { onMessage: { addListener: fn => { handler = fn; } } },
      extension: { isAllowedIncognitoAccess: async () => false },
      storage: { local: { get: async () => ({pairingKey: "b".repeat(64)}) }, session: {
        get: async key => ({ [key]: structuredClone(storage[key]) }),
        set: async value => Object.assign(storage, structuredClone(value)),
        remove: async key => { delete storage[key]; },
      } },
      tabs: { remove: async id => calls.closed.push(id), onRemoved: { addListener() {} } },
      history: { deleteUrl: async ({ url }) => calls.deleted.push(url) },
    },
    fetch: async (url, options) => {
      calls.requests.push({ url, options });
      if (url.endsWith('/api/session')) return { ok: true, json: async () => ({ token: 'ui-token' }) };
      return { ok: true, status: 200, text: async () => 'stalker_pong' };
    },
  });
  return { calls, handler, storage };
}

const scanToken = 'a'.repeat(64);
function sender(url, id = 7) { return { url, frameId: 0, tab: { id, incognito: false } }; }

test('ordinary tabs cannot ping, feed, delete history, or close', async () => {
  const { handler, calls } = backgroundHarness();
  for (const action of ['bridge_ping', 'bridge_feed', 'clean_history', 'close_tab']) {
    const reply = await handler({ action }, sender('https://www.google.com/search?q=ordinary'));
    assert.equal(reply.status, 403);
  }
  assert.equal(calls.requests.filter(r => r.url.includes(':60067')).length, 0);
  assert.deepEqual(calls.closed, []);
  assert.deepEqual(calls.deleted, []);
});

test('owned queries survive pagination and background restart; unrelated navigation loses ownership', async () => {
  const first = backgroundHarness();
  const initial = sender(`https://www.google.com/search?q=Example#stalker_token=${scanToken}`);
  assert.equal((await first.handler({ action: 'bridge_ping' }, initial)).ok, true);
  const resumed = backgroundHarness(first.storage);
  const next = sender('https://www.google.com/search?q=Example&start=10');
  assert.equal((await resumed.handler({ action: 'bridge_ping' }, next)).ok, true);
  const request = resumed.calls.requests.find(r => r.url.includes(':60067'));
  assert.equal(request.options.headers['X-Stalker-Scan'],
    require('node:crypto').createHmac('sha256', 'b'.repeat(64)).update(scanToken).digest('hex'));
  await resumed.handler({ action: 'clean_history', urls: [next.url, 'https://www.google.com/search?q=unrelated'] }, next);
  assert.deepEqual(resumed.calls.deleted, [next.url]);
  assert.equal((await resumed.handler({ action: 'close_tab' }, sender('https://www.google.com/search?q=unrelated'))).status, 403);
  assert.deepEqual(resumed.calls.closed, []);
});

test('owned verification pages are allowed only for the same continuing query', async () => {
  const { handler, calls } = backgroundHarness();
  const initial = sender(`https://www.google.com/search?q=Example#stalker_token=${scanToken}`);
  await handler({ action: 'bridge_ping' }, initial);
  const verify = sender(`https://www.google.com/sorry/index?continue=${encodeURIComponent('https://www.google.com/search?q=Example')}`);
  assert.equal((await handler({ action: 'bridge_ping' }, verify)).ok, true);
  await handler({ action: 'close_tab' }, verify);
  assert.deepEqual(calls.closed, [7]);
});

test('an initial verification redirect can register the original scan credential', async () => {
  const { handler } = backgroundHarness();
  const continuation = `https://www.google.com/search?q=Example#stalker_token=${scanToken}`;
  const verify = sender(`https://www.google.com/sorry/index?continue=${encodeURIComponent(continuation)}`);
  assert.equal((await handler({ action: 'bridge_ping' }, verify)).ok, true);
});

test('sign in gates are distinct from account links and result snippets', () => {
  const detector = source.slice(source.indexOf('function requiresSignIn('),
    source.indexOf('function isCaptchaOrVerifyPage('));
  const requiresSignIn = vm.runInNewContext(detector + '; requiresSignIn');
  function page(textContent, results = false) {
    return { body: { textContent }, querySelector: selector =>
      results && selector.includes('#rso h3') ? {} : null };
  }
  assert.equal(requiresSignIn(page('Sign in to confirm you’re not a bot')), true);
  assert.equal(requiresSignIn(page('Sign in to verify that you are human')), true);
  assert.equal(requiresSignIn(page('Sign in to see your search results')), true);
  assert.equal(requiresSignIn(page('Sign in')), false);
  assert.equal(requiresSignIn(page('Sign in to confirm you’re not a bot', true)), false);
});

test('a sign in wall is skipped only after the app confirms tab ownership', async () => {
  for (const owned of [false, true]) {
    const messages = [];
    vm.runInNewContext(source, {
      URLSearchParams, clearTimeout, crypto: require('node:crypto').webcrypto,
      window: { location: new URL('https://www.google.com/search?q=Example') },
      document: { body: { textContent: 'Sign in to confirm you’re not a robot' },
        querySelector: () => null },
      browser: { runtime: { sendMessage: async msg => {
        messages.push(msg);
        return { ok: owned, text: msg.action === 'bridge_ping' ? 'stalker_pong' : 'stalker_received_ok' };
      } } },
    });
    await new Promise(setImmediate);
    if (!owned) {
      assert.deepEqual(messages.map(m => m.action), ['bridge_ping']);
      continue;
    }
    const feed = messages.find(m => m.action === 'bridge_feed').payload;
    assert.equal(feed.results.length, 0);
    assert.equal(feed.done, true);
    assert.equal(feed.diag, 'sign_in_required');
    assert.equal(messages.at(-1).action, 'close_tab');
  }
});
