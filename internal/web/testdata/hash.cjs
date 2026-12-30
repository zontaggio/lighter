const assert = require('node:assert/strict')
const vm = require('node:vm')
const source = require('node:fs').readFileSync('assets/app.js', 'utf8')
const sent = []
const form = { dataset: { action: '/api/v1/applications/test', method: 'PATCH', all: '', auto: '' },
  elements: {}, getAttribute() {}, setAttribute() {}, removeAttribute() {} }
const algorithm = { name: 'http_basic_auth_hash_algorithm', value: 'bcrypt',
  closest: selector => selector === 'form' ? form : null,
  dispatchEvent: () => change({ target: algorithm }) }
const boxes = ['bcrypt', 'argon2id', 'argon2id'].map(value => ({ dataset: { when: algorithm.name + '=' + value } }))
let change
const page = {
  Event, document: { addEventListener(name, fn) { if (name === 'change') change = fn } },
  $: selector => selector === 'input' ? algorithm : { focus() {} },
  $$: selector => selector === '[name]' ? [algorithm] : selector === '[data-when]' ? boxes : [],
  shut() {}, send: async (method, path, body) => { sent.push([method, path, body[algorithm.name]]); return {ok:true, data:{}} },
  after: async () => {}
}
for (const name of ['choose', 'values', 'conditions', 'submit']) {
  const start = source.indexOf((name === 'submit' ? 'async ' : '') + 'function ' + name + '(')
  vm.runInNewContext(source.slice(start, source.indexOf('\n}', start) + 2), page)
}
const start = source.indexOf("document.addEventListener('change'")
vm.runInNewContext(source.slice(start, source.indexOf('\n})', start) + 3), page)
page.conditions(form)
assert.deepEqual(boxes.map(b => b.hidden), [false, true, true])
for (const value of ['argon2id', 'bcrypt']) {
  page.choose({ dataset: { value }, closest: s => s === '.listbox' ? {} : null, getAttribute() {} })
  const argon = value === 'argon2id'
  assert.deepEqual(boxes.map(b => b.hidden), [argon, !argon, !argon])
  assert.deepEqual(sent.pop(), ['PATCH', form.dataset.action, value])
}
