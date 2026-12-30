// Exercise the terminal callbacks with controlled PTY and EventSource responses.
const assert = require('node:assert/strict')
const vm = require('node:vm')
const js = require('node:fs').readFileSync('assets/terminal.js', 'utf8')
const tick = () => new Promise(resolve => setImmediate(resolve))
async function run() {
  const field = { value: 'server:web', addEventListener(_, fn) { this.change = fn } }
  const box = { dataset: {} }, state = { setAttribute() {} }, calls = []
  let focus = 0, source, resolveStart
  class Terminal {
    loadAddon() {} open() {} reset() {} onData() {} onResize() {}
    focus() { focus++ }
  }
  class EventSource {
    constructor() { source = this }
    close() { this.closed = true }
    addEventListener(_, fn) { this.end = fn }
  }
  vm.runInNewContext(js, {
    document: {}, Terminal, EventSource, addEventListener() {},
    getComputedStyle: () => ({ getPropertyValue: () => '' }),
    FitAddon: { FitAddon: class { fit() {} } }, ResizeObserver: class { observe() {} },
    $$: s => s === '[data-terminal]' ? [box] : [],
    $: s => s === 'input[name=target]' ? field : s === '.state' ? state : {},
    send(method, path) {
      calls.push([method, path])
      return new Promise(resolve => { if (method === 'POST') resolveStart = resolve })
    }
  })
  resolveStart({ ok: false, data: { message: 'Container not running' } })
  await tick()
  assert.equal(state.textContent, 'Container not running')
  assert.equal(source, undefined)
  field.change()
  const stale = resolveStart
  field.change()
  resolveStart({ ok: true, data: { id: 'new' } })
  await tick()
  source.onopen()
  stale({ ok: true, data: { id: 'old' } })
  await tick()
  assert.equal(state.textContent, 'Connected')
  assert.equal(focus, 1)
  assert.deepEqual(calls.at(-1), ['DELETE', '/api/ui/terminal/old'])
  source.onerror()
  assert.equal(source.closed, true)
  assert.equal(state.textContent, 'The connection was lost.')
  assert.deepEqual(calls.at(-1), ['DELETE', '/api/ui/terminal/new'])
  const closed = source
  field.change()
  resolveStart({ ok: false, data: { message: 'Unauthorized' } })
  await tick()
  assert.equal(state.textContent, 'Unauthorized')
  assert.equal(source, closed)
  assert.equal(source.closed, true)
}
run().catch(e => { console.error(e); process.exitCode = 1 })
