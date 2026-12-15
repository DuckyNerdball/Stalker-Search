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
