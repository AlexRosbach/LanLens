// Exercise the expressions and Code nodes that ship in the importable examples.
// No network requests, credentials, n8n instance or additional packages required.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

const directory = new URL('../docs/examples/n8n/', import.meta.url);
const names = ['read-devices', 'missing-catalog-applications', 'read-saved-dashboard', 'start-network-scan'];
const examples = Object.fromEntries(names.map(name => [name, JSON.parse(readFileSync(new URL(name + '.json', directory), 'utf8'))]));
const find = (workflow, name) => {
  const node = workflow.nodes.find(item => item.name === name);
  assert.ok(node, `Missing node: ${name}`);
  return node;
};
const run = (workflow, name, json, { references = {}, runIndex = 0 } = {}) => {
  const items = (Array.isArray(json) ? json : [json]).map(value => ({ json: value }));
  const input = { all: () => items, first: () => items[0] };
  const lookup = nodeName => ({ first: () => ({ json: references[nodeName] }) });
  return new Function('$input', '$', '$runIndex', find(workflow, name).parameters.jsCode)(input, lookup, runIndex);
};
const expression = (value, pageCount, body) => new Function('$pageCount', '$response',
  `return (${value.trim().slice(3, -2)});`)(pageCount, { body });

for (const workflow of Object.values(examples)) {
  assert.equal(workflow.active, false);
  assert.equal(workflow.nodes[0].type, 'n8n-nodes-base.manualTrigger');
  const nodeNames = new Set(workflow.nodes.map(node => node.name));
  assert.equal(nodeNames.size, workflow.nodes.length);
  for (const [source, outputs] of Object.entries(workflow.connections)) {
    assert.ok(nodeNames.has(source));
    for (const branch of outputs.main) for (const edge of branch) assert.ok(nodeNames.has(edge.node));
  }
  for (const node of workflow.nodes) {
    assert.equal(Object.hasOwn(node, 'credentials'), false, 'Templates must not contain credential IDs');
    if (node.type !== 'n8n-nodes-base.httpRequest') continue;
    assert.equal(node.typeVersion, 4.2);
    assert.equal(node.parameters.authentication, 'genericCredentialType');
    assert.equal(node.parameters.genericAuthType, 'httpHeaderAuth');
    assert.equal(node.retryOnFail, false);
    assert.equal(node.parameters.options.response.response.neverError, false);
    assert.equal(node.parameters.options.redirect.redirect.followRedirects, false);
    assert.equal(Object.hasOwn(node.parameters, 'headerParameters'), false);
    assert.ok(node.parameters.url.includes("$('Configure LanLens').first().json.baseUrl"));
  }
}

const devices = examples['read-devices'];
assert.equal(find(devices, 'Read devices').parameters.options.pagination, undefined);
assert.deepEqual(run(devices, 'Output devices', { items: [{ id: 1 }, { id: 1 }, { id: 2 }], total: 99 }),
  [{ json: { id: 1 } }, { json: { id: 2 } }]);
assert.throws(() => run(devices, 'Output devices', { items: null }));

const apps = examples['missing-catalog-applications'];
const pagination = find(apps, 'Read all missing catalog products').parameters.options.pagination.pagination;
assert.equal(pagination.paginationMode, 'updateAParameterInEachRequest');
assert.equal(pagination.limitPagesFetched, false);
assert.equal(pagination.requestInterval, 250);
const offset = pagination.parameters.parameters[0];
assert.deepEqual([offset.type, offset.name], ['qs', 'offset']);
for (const total of [0, 1, 100, 101, 200, 201, 250, 1001, 5001]) {
  const products = Array.from({ length: total }, (_, id) => ({ id: String(id), catalog_status: 'missing' }));
  const pages = [];
  let pageCount = 0;
  let complete;
  do {
    const requestOffset = expression(offset.value, pageCount, {});
    assert.equal(requestOffset, pageCount * 100);
    const body = { products: products.slice(requestOffset, requestOffset + 100), total };
    pages.push(body);
    // n8n's official pagination helper increments before its completion check.
    pageCount += 1;
    complete = expression(pagination.completeExpression, pageCount, body);
    assert.ok(pageCount < 1000, 'Pagination did not terminate');
  } while (!complete);
  assert.equal(pageCount, Math.max(1, Math.ceil(total / 100)));
  assert.equal(run(apps, 'Validate and output products', pages).length, total);
}
const missing = id => ({ id, catalog_status: 'missing' });
assert.throws(() => run(apps, 'Validate and output products', [
  { products: [missing('a')], total: 2 }, { products: [missing('a')], total: 2 },
]));
assert.throws(() => run(apps, 'Validate and output products', [
  { products: [missing('a')], total: 2 }, { products: [], total: 2 },
]));
assert.throws(() => run(apps, 'Validate and output products', [
  { products: [missing('a')], total: 1 }, { products: [missing('b')], total: 2 },
]));
assert.throws(() => run(apps, 'Validate and output products', { products: [{ id: 'a', catalog_status: 'unknown' }], total: 1 }));

const dashboard = examples['read-saved-dashboard'];
assert.equal(find(dashboard, 'Read saved dashboard').parameters.queryParameters.parameters[0].value, '5000');
assert.equal(find(dashboard, 'Read saved dashboard').parameters.options.pagination, undefined);
assert.equal(run(dashboard, 'Validate and output dashboard devices', { devices: [{ id: 1 }], total: 1 }).length, 1);
assert.deepEqual(run(dashboard, 'Validate and output dashboard devices', { devices: [], total: 0 }), []);
assert.throws(() => run(dashboard, 'Validate and output dashboard devices', { devices: [{ id: 1 }], total: 5001 }));
assert.throws(() => run(dashboard, 'Validate and output dashboard devices', { devices: [{ id: 1 }, { id: 1 }], total: 2 }));

const scan = examples['start-network-scan'];
assert.equal(scan.nodes.filter(node => node.parameters.method === 'POST').length, 1);
assert.equal(find(scan, 'Read scan status').parameters.options.pagination, undefined,
  'Pagination is unsuitable for polling unchanged status responses');
assert.deepEqual(find(scan, 'Wait five seconds').parameters, { resume: 'timeInterval', amount: 5, unit: 'seconds' });
assert.throws(() => run(scan, 'Prepare scan request', { is_running: true }));
assert.throws(() => run(scan, 'Require accepted start', { success: false, message: 'Scan already running' }));
assert.throws(() => run(scan, 'Require accepted start', { message: 'Invalid acknowledgement' }));
assert.equal(run(scan, 'Require accepted start', { success: true })[0].json.accepted, true);
const references = { 'Prepare scan request': { previousScanId: 10, requestedAtMs: Date.now() } };
for (const runIndex of [0, 1, 2, 3, 4, 5, 10, 118]) {
  const result = run(scan, 'Assess scan result', { is_running: true }, { references, runIndex })[0].json;
  assert.equal(result.complete, false);
  assert.equal(result.attempts, runIndex + 1);
}
assert.throws(() => run(scan, 'Assess scan result', { is_running: true }, { references, runIndex: 119 }));
assert.throws(() => run(scan, 'Assess scan result', { is_running: true }, {
  references: { 'Prepare scan request': { previousScanId: 10, requestedAtMs: Date.now() - 600001 } },
}));
const completed = { is_running: false, last_scan: { id: 11, status: 'done', scan_type: 'manual', finished_at: '2026-01-01T10:00:00Z' } };
assert.equal(run(scan, 'Assess scan result', completed, { references })[0].json.result.discovery_complete, true);
for (const change of [{ id: 10 }, { status: 'error' }, { scan_type: 'scheduled' }, { finished_at: null }]) {
  assert.throws(() => run(scan, 'Assess scan result', { ...completed, last_scan: { ...completed.last_scan, ...change } }, { references }));
}
assert.throws(() => run(scan, 'Assess scan result', {}, { references }));

console.log(`Validated ${names.length} n8n workflows: credentials, pagination boundaries/completeness, dashboard truncation, scan admission, repeated polling, failure and timeout.`);
