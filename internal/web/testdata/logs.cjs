const assert = require('node:assert/strict')
const vm = require('node:vm')
const js = require('node:fs').readFileSync('assets/app.js', 'utf8')
const prefs = new Map([['log-level', 'invalid']])
const selectors = new Map()
let frame, keydown
function el(tag, props, ...children) {
  return Object.assign({
    tag, style: {}, classList: { add() {} }, value: '', children,
    append(...parts) { this.children.push(...parts) },
    replaceChildren(...parts) { this.children = parts },
    after() {}, focus() { this.focused = true }, select() {}
  }, props)
}
const log = el('pre', { dataset: { source: '/logs' }, scrollTop: 0, clientHeight: 440, scrollHeight: 10000 })
const tools = el('div')
let menu
const save = el('button', { lastChild: {}, replaceWith(node) { menu = node } })
selectors.set('[data-logsave]', save)
const search = el('input')
selectors.set('input', search)
selectors.set('[data-logfilter]', search)
const context = {
  URL, TextEncoder, el, icon: name => el('svg', { name }), location: { href: 'https://example.test/' },
  $: s => selectors.get(s) || el('button'),
  ResizeObserver: class { observe() {} }, requestAnimationFrame(fn) { frame = fn; return 1 },
  localStorage: { getItem: k => prefs.get(k), setItem: (k, v) => prefs.set(k, v) },
  document: { addEventListener(_, fn) { keydown = fn } }
}
const start = js.indexOf("document.addEventListener('keydown', e => {\n  if ((e.ctrlKey")
vm.runInNewContext(js.slice(start, js.indexOf("\n})", start) + 3), context)
const add = vm.runInNewContext(js.slice(js.indexOf('function logViewer('), js.indexOf('function follow(log)')) + 'logViewer', context)(log, tools)
const [toggle, choices] = menu.children
assert.equal(toggle.ariaExpanded, 'false')
assert.ok(choices.hidden)
assert.equal(choices.children[0], save)
assert.equal(save.lastChild.textContent, 'Download visible logs')
assert.equal(typeof save.onclick, 'function')
assert.equal(choices.children[1].href, 'https://example.test/logs?download=1')
add({ text: '<span> & &lt;literal&gt;' })
frame()
assert.equal(log.children[1].children[0], '<span> & &lt;literal&gt;\n')
add({ text: Array.from({ length: 50000 }, (_, i) => 'info entry ' + i).join('\n') })
frame()
const [level, view, count] = tools.children
assert.equal(count.textContent, '50000 lines')
assert.equal(level.value, '')
assert.equal(view.children.at(-1), 'Grid view')
assert.ok(log.children.length < 50)
assert.equal(log.children[0].style.height, '0px')
assert.equal(log.children[1].children[0], 'info entry 0\n')
search.value = 'ENTRY 32109'
search.oninput()
frame()
assert.equal(count.textContent, '1 lines')
assert.equal(log.children[1].children[1].tag, 'mark')
assert.equal(log.children[1].children[1].textContent, 'entry 32109')
let stops = 0
for (const active of [false, true]) keydown({ ctrlKey: true, key: 'f', target: { matches: () => active }, preventDefault() { stops++ } })
assert.equal(stops, 1)
assert.ok(search.focused)
view.onclick()
frame()
assert.equal(prefs.get('log-text'), false)
assert.equal(view.children.at(-1), 'Text view')
add({ text: 'error new line' })
search.value = ''
search.oninput()
frame()
assert.equal(count.textContent, '50000 lines')
level.value = 'error'
level.onchange()
frame()
assert.equal(count.textContent, '1 lines')
assert.equal(log.children[1].children.at(-1), 'error new line\n')
