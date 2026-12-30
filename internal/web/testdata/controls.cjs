const assert = require('node:assert/strict')
const source = require('node:fs').readFileSync('assets/app.js', 'utf8')
const timers = [], errors = [], messages = new Set(), options = []
const box = { append(n) { messages.add(n) } }
const trigger = { dataset: {}, textContent: 'Choose', setAttribute() {}, closest: () => ({ append(e) { errors.push(e.textContent) } }) }
const el = (_, props) => ({ ...props, setAttribute() {}, append() {}, remove() { messages.delete(this) } })
const $ = sel => sel === '#toasts' ? box : sel === '.chips' ? { replaceChildren() {} } :
  sel === ':scope > button' || sel === '[data-list="ids"] > button' ? trigger : null
const $$ = sel => sel === '[aria-selected=true]' ? options : []
const ctx = { $, $$, el, CSS: { escape: s => s }, Event, document: { body: { append() {} } }, setTimeout: fn => timers.push(fn) }
for (const name of ['codeEditor', 'chips', 'explain', 'toast', 'shut']) {
  const start = source.indexOf('function ' + name + '(')
  assert(start >= 0)
  require('node:vm').runInNewContext(source.slice(start, source.indexOf('\n}', start) + 2), ctx)
}
const area = { value: '  x', selectionStart: 3, selectionEnd: 3, dispatchEvent(e) { assert.equal(e.type, 'input') },
  setRangeText(text, from, to) { this.value = this.value.slice(0, from) + text + this.value.slice(to); this.selectionEnd = this.selectionStart = from + text.length } }
ctx.codeEditor(area)
for (const [key, expected] of [['Enter','  x\n  '], ['Tab','  x\n    '], ['Escape','  x\n    '], ['Tab','  x\n    ']]) {
  area.onkeydown({ key, preventDefault() {} })
  assert.equal(area.value, expected)
}
const readonly = { readOnly: true }
ctx.codeEditor(readonly)
assert.equal(readonly.onkeydown, undefined)
for (const [name, expected] of [['Alpha','Alpha'],['Beta','Alpha, Beta'],['Gamma','3 selected']]) {
  options.push({ textContent: name })
  ctx.chips({})
  assert.equal(trigger.textContent, expected)
}
options.length = 0
ctx.chips({})
assert.equal(trigger.textContent, 'Choose')
ctx.explain({ errors: { ids: ['Required'], 'ids.1': ['Unknown'] } }, {})
ctx.explain({}, {})
assert.deepEqual(errors, ['Required', 'Unknown'])
ctx.toast('Keep this', false, true)
const [persistent] = messages
persistent.onmouseenter?.()
persistent.onmouseleave?.()
assert.equal(timers.length, 0)
for (let i = 0; i < 5; i++) ctx.toast('Normal')
timers.forEach(fn => fn())
assert.deepEqual([...messages], [persistent])
persistent.onclick()
assert.equal(messages.size, 0)
const menu = { hidden: false }
let expanded = true
ctx.$ = () => menu
ctx.$$ = () => [{ setAttribute(_, v) { expanded = v } }]
ctx.shut()
assert.equal(menu.hidden, true)
assert.equal(expanded, 'false')
assert(source.includes("if (t.closest('.menu')) shut()"))
