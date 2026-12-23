const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');
const { join } = require('node:path');
const { test } = require('node:test');
const vm = require('node:vm');

const source = readFileSync(join(__dirname, '../src/ui.rs'), 'utf8');
const render = source.match(/function renderReport\(data\) \{[\s\S]*?(?=\n      function renderTableRows)/)[0];

function element() {
  return {
    hidden: true, children: [],
    set textContent(value) { this.text = value; this.children = []; },
    get textContent() { return this.text; },
    set innerHTML(_) { throw new Error('Provider warnings must be rendered as text'); },
    appendChild(child) { this.children.push(child); },
    scrollIntoView() {},
  };
}

function report(warnings) {
  return {
    target_label: 'Example', raw_hits_count: 0, stopped: false,
    provider_warnings: warnings,
    summary: { total: 0, high_risk: 0, medium_risk: 0, low_risk: 0,
      discovered_emails: [], discovered_phones: [], public_calendars: [], profiles: [] },
  };
}

test('partial results display safe warnings and a later scan clears them', () => {
  const nodes = new Map();
  const labels = new Map();
  const get = id => { if (!nodes.has(id)) nodes.set(id, element()); return nodes.get(id); };
  const context = vm.createContext({
    document: { getElementById: get, createElement: element },
    resultsSection: element(),
    createTagList: (id, items, label) => labels.set(id, label),
    renderTableRows() {},
  });
  vm.runInContext(render, context);
  const warning = 'Reddit: request refused (HTTP 403) <img src=x>';
  context.renderReport(report([warning]));
  assert.equal(get('provider-warnings').hidden, false);
  assert.equal(get('provider-warning-list').children[0].textContent, warning);
  assert.equal(labels.get('fp-calendars'), 'None found; some sources unavailable');
  context.renderReport(report([]));
  assert.equal(get('provider-warnings').hidden, true);
  assert.equal(get('provider-warning-list').children.length, 0);
  assert.equal(labels.get('fp-calendars'), 'None found');
});

test('manual checks send a query only on click and clear after the next scan', () => {
  const nodes = new Map();
  const get = id => { if (!nodes.has(id)) nodes.set(id, element()); return nodes.get(id); };
  const opened = [];
  const context = vm.createContext({
    URL, window: { open: (...args) => opened.push(args) },
    document: { getElementById: get, createTextNode: text => ({text}),
      createElement: () => ({...element(), addEventListener(type, cb) { this[type] = cb; }}) },
    resultsSection: element(), createTagList() {}, renderTableRows() {},
  });
  vm.runInContext(render, context);
  const query = '"A & B" #example';
  context.renderReport({...report(['Unavailable']), manual_searches:
    ['DataCite', 'DuckDuckGo', 'Reddit', 'https://invalid.example'].map(name => [name, query])});
  const items = get('manual-search-list').children;
  assert.equal(items.length, 3);
  assert.equal(opened.length, 0);
  for (const item of items) item.children[0].click();
  assert.deepEqual(opened.map(([url]) => new URL(url).hostname),
    ['commons.datacite.org', 'duckduckgo.com', 'www.reddit.com']);
  for (const [url, , options] of opened) {
    assert.equal([...new URL(url).searchParams.values()][0], query);
    assert.equal(options, 'noopener,noreferrer');
  }
  context.renderReport(report([]));
  assert.equal(get('manual-search-list').children.length, 0);
  assert.equal(get('manual-searches').hidden, true);
});
