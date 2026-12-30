const assert = require('node:assert/strict')
const vm = require('node:vm')
const js = require('node:fs').readFileSync('assets/app.js', 'utf8')
const start = js.indexOf('async function graph(')
const tick = () => new Promise(resolve => setImmediate(resolve))
function el(tag, props) {
  return Object.assign({
    tag, style: {}, children: [], classList: { toggle() {} },
    append(...parts) { this.children.push(...parts) },
    prepend(...parts) { this.children.unshift(...parts) },
    replaceChildren(...parts) { this.children = parts },
    focus() {}, setPointerCapture() {}, closest() { return null }
  }, props)
}

async function run() {
  const view = el('div', { clientWidth: 1600, clientHeight: 1000, getBoundingClientRect: () => ({ left: 0, top: 0 }) })
  const world = el('div'), requests = [], errors = []
  const root = { dataset: { canvas: '/canvas/api/servers/canvas', team: '3' }, isConnected: true }
  const node = { zone: 'host', project: { uuid: 'p' }, environment: { uuid: 'e' } }
  const data = {
    can_edit: true, can_move_groups: true, can_move_zones: true,
    zones: [{ id: 'host', position: { x: 40, y: -10 } }], positions: [], links: [],
    nodes: [{ ...node, id: 'a', saved: { x: 10, y: 15 } }, { ...node, id: 'b' },
      { ...node, id: 'c', environment: { uuid: 'other' } }]
  }
  let ok = true
  const ctx = {
    el, icon: name => el('svg', { name }), document: { createElementNS: () => el('svg') }, toast: text => errors.push(text), explain: () => 'Failed',
    $: s => s === '.graph' ? view : s === '.graph-world' ? world : el('div'),
    async send(method, path, body) {
      if (method === 'GET') return { ok: true, data }
      requests.push([method, path, JSON.parse(JSON.stringify(body.positions))])
      return { ok, data: {} }
    }
  }
  vm.runInNewContext(js.slice(start, js.indexOf('\n}', start) + 2), ctx)
  await ctx.graph(root)
  const positions = () => world.children.slice(1).map(n => n.style.transform)
  const initial = positions()
  assert.deepEqual(initial, ['translate(40px,-10px)', 'translate(70px,75px)', 'translate(60px,175px)', 'translate(60px,275px)'])
  async function drag(target) {
    target.onpointerdown({ target, pointerId: 1, button: 0, stopPropagation() {}, clientX: 1, clientY: 2 })
    view.onpointermove({ pointerId: 1, clientX: 11, clientY: 22 })
    view.onlostpointercapture({ pointerId: 1 })
    await tick()
  }
  const [, host, a] = world.children
  await drag(host)
  assert.deepEqual(requests[0], ['PATCH', '/canvas/api/servers/canvas/positions?team=3', { host: { x: 50, y: 10 } }])
  assert.equal(positions()[1], 'translate(80px,95px)')
  await drag(a)
  assert.deepEqual(requests[1], ['PATCH', '/canvas/api/projects/p/environments/e/canvas/positions?team=3',
    { a: { x: 20, y: 35 }, b: { x: 10, y: 135 } }])
  const moved = positions()
  assert.equal(moved[3], 'translate(70px,295px)')
  ok = false
  await drag(host)
  assert.deepEqual(positions(), moved)
  view.onkeydown({ target: a, key: 'ArrowLeft', preventDefault() {} })
  await tick()
  assert.deepEqual(positions(), moved)
  assert.deepEqual(errors, ['Failed', 'Failed'])
  // Two fingers that double their distance double the zoom around their middle, and move nothing.
  const scale = () => Number(world.style.transform.match(/scale\((.+)\)/)[1])
  const before = scale()
  for (const [pointerId, clientX] of [[1, 750], [2, 850]]) a.onpointerdown({ target: a, pointerId, button: 0, stopPropagation() {}, clientX, clientY: 300 })
  for (const [pointerId, clientX] of [[1, 700], [2, 900]]) view.onpointermove({ pointerId, clientX, clientY: 300 })
  for (const pointerId of [1, 2]) { view.onpointerup({ pointerId }); view.onlostpointercapture({ pointerId }) }
  await tick()
  assert.ok(Math.abs(scale() / before - 2) < 1e-9)
  assert.deepEqual(positions(), moved)
  assert.equal(requests.length, 4)
  data.can_edit = false
  await ctx.graph(root)
  await drag(world.children[2])
  assert.deepEqual(positions(), initial)
  assert.equal(requests.length, 4)
}
run().catch(e => { console.error(e); process.exitCode = 1 })
