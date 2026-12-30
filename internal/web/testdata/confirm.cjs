const assert = require('node:assert/strict')
const js = require('node:fs').readFileSync('assets/app.js', 'utf8')
const start = js.indexOf('function checkedActions(')
const nodes = {}
let submitted
const open = require('node:vm').runInNewContext(js.slice(start, js.indexOf('\n}', js.indexOf('async function showConfirm(')) + 2) + '\nshowConfirm', {
  el: (tag, props) => nodes[tag] = { ...props, append() {}, setAttribute() {}, showModal() {}, close() {}, focus() {} },
  icon: name => name,
  document: { body: { dataset: {}, append() {} } },
  send: async () => ({ data: { confirmed: true } }),
  act: (_, body) => { submitted = body.docker_cleanup }
})
async function check() {
  await open({}, { Label: 'Resource Name', Value: 'web', Password: true }, () => { submitted = true })
  const submit = () => nodes.form.onsubmit({ preventDefault() {}, stopPropagation() {} })
  nodes.input.value = 'wrong'
  await submit()
  assert.equal(submitted, undefined)
  nodes.input.value = 'web'
  await submit()
  assert.equal(submitted, true)
  const options = { Checks: [{ Name: 'docker_cleanup', Value: true }] }
  await open({}, options)
  nodes.input.checked = false
  nodes.dialog.close()
  for (const value of [true, false]) {
    await open({}, options)
    assert.equal(nodes.input.checked, true)
    nodes.input.checked = value
    await nodes.form.onsubmit({ preventDefault() {}, stopPropagation() {} })
    assert.equal(submitted, value)
  }
}
check().catch(err => { console.error(err); process.exitCode = 1 })
