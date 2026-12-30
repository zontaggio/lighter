const assert = require('node:assert/strict')
const vm = require('node:vm')
const js = require('node:fs').readFileSync('assets/app.js', 'utf8')
let now = 0, reloads = 0, source
const timers = new Map()
const context = {
  JSON, Number, location: { pathname: '/vulnerabilities' },
  Date: { now: () => now },
  setTimeout(fn, ms) { const id = timers.size + 1; timers.set(id, { fn, at: now + ms }); return id },
  clearTimeout(id) { if (timers.has(id)) timers.get(id).fn = null },
  EventSource: class { constructor() { source = this } },
  CustomEvent: class {},
  document: { body: { dataset: { live: '' } }, dispatchEvent() {}, addEventListener() {} },
  refresh() { reloads++ }
}
const from = js.indexOf('let waiting, due')
vm.runInNewContext(js.slice(from, js.indexOf('\n}\n', from) + 3) + 'live()', context)
const send = (type, uuid) => source.onmessage({ data: JSON.stringify({ type, uuid }) })
const pass = ms => {
  now += ms
  for (const t of timers.values()) if (t.fn && t.at <= now) { const fn = t.fn; t.fn = null; fn() }
}

// A step of a running scan does not load the page of another place again.
send('image_scan_progress', 'x')
pass(60000)
assert.equal(reloads, 0)

// Results of many scans load it once per interval.
for (const uuid of 'abcdefgh') { send('image_scan_updated', 'app-' + uuid); pass(1000) }
assert.equal(reloads, 0)
pass(2000)
assert.equal(reloads, 1)
pass(60000)
assert.equal(reloads, 1)

// Other events do not wait for that interval.
send('image_scan_updated', 'app-a')
send('status_changed', 'app-a')
pass(400)
assert.equal(reloads, 2)
pass(60000)
assert.equal(reloads, 2)

// The page of the resource shows each step.
context.location.pathname = '/project/p/environment/e/application/a1/vulnerabilities'
send('image_scan_progress', 'a1')
pass(400)
assert.equal(reloads, 3)
