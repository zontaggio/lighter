const assert = require('node:assert/strict')
const source = require('node:fs').readFileSync('assets/app.js', 'utf8')
const timers = [], errors = [], messages = new Set(), options = []
const box = { append(n) { messages.add(n) } }
const trigger = { dataset: {}, textContent: 'Choose', setAttribute() {}, closest: () => ({ append(e) { errors.push(e.textContent) } }) }
const el = (_, props) => ({ ...props, setAttribute() {}, append() {}, remove() { messages.delete(this) } })
const $ = sel => sel === '#toasts' ? box : sel === '.chips' ? { replaceChildren() {} } :
  sel === ':scope > button' || sel === '[data-list="ids"] > button' ? trigger : null
const $$ = sel => sel === '[aria-selected=true]' ? options : []
const ctx = { $, $$, el, CSS: { escape: s => s }, Event, document: { execCommand: () => false, body: { append() {} } }, setTimeout: fn => timers.push(fn) }
for (const name of ['refreshStatus', 'splitImageName', 'tokens', 'buildPackDefaults', 'query', 'positionList', 'checkedActions', 'fileMountPath', 'composePaths', 'clonePrompt', 'savedPalette', 'codeEditor', 'sharedVariables', 'chips', 'explain', 'toast', 'shut']) {
  const start = source.indexOf('function ' + name + '(')
  assert(start >= 0)
  require('node:vm').runInNewContext(source.slice(start, source.indexOf('\n}', start) + 2), ctx)
}
const area = { setSelectionRange() {}, value: '  x', selectionStart: 3, selectionEnd: 3, dispatchEvent(e) { assert.equal(e.type, 'input') },
  setRangeText(text, from, to) { this.value = this.value.slice(0, from) + text + this.value.slice(to); this.selectionEnd = this.selectionStart = from + text.length } }
const variable = { ...area, value: 'prefix-{{team.S', focus() {} }
variable.selectionStart = variable.selectionEnd = variable.value.length
ctx.document.getElementById = () => variable
const choices = { dataset: { insert: 'field' }, options: [{}, {value:'{{team.SAMPLE}}'}, {value:'{{server.SAMPLE}}'}] }
ctx.sharedVariables(choices)
variable.oninput()
assert(choices.options[2].hidden)
variable.onkeydown({ key: 'Tab', preventDefault() {} })
assert.equal(variable.value, 'prefix-{{team.SAMPLE}}')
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

// A record that points elsewhere is replaced only after a confirmation.
const from = source.indexOf('async function submit(')
const sent = [], questions = [], finished = []
const form = { dataset: { method: 'POST', action: '/dns', body: '{"hostname":"a.test"}' }, getAttribute() {}, setAttribute() {}, removeAttribute() {} }
const page = {
  $$: () => [], values: () => ({ address: '' }), initial: new WeakMap(), toast() {}, explain() {}, Object, JSON,
  send: async (method, url, body) => { sent.push([url, body]); return url === '/dns' ? { ok: false, status: 409, data: { conflict: { record_id: 'r1', current: '1.1.1.1', proposed: '2.2.2.2' } } } : { ok: true, data: {} } },
  showConfirm: (_, question, resume) => questions.push([question, resume]), after: async () => finished.push(1),
}
require('node:vm').runInNewContext(source.slice(from, source.indexOf('\n}', from) + 2), page)
page.submit(form).then(async () => {
  assert.equal(questions[0][0].Points[0], '1.1.1.1 becomes 2.2.2.2.')
  assert.equal(sent.length, 1)
  await questions[0][1]()
  assert.deepEqual({ ...sent[1][1] }, { address: '', hostname: 'a.test', record_id: 'r1', current: '1.1.1.1' })
  assert.equal(sent[1][0], '/dns/replace')
  assert.equal(finished.length, 1)
  form.dataset = { method: 'POST', action: '/create' }
  for (const [pack, input, expected] of [
    ['dockerfile', '/nested/custom', '/nested/custom'],
    ['dockerfile', '', '/Dockerfile'],
    ['dockercompose', '/ignore', undefined],
  ]) {
    page.values = () => ({ build_pack: pack, dockerfile_location: input })
    await page.submit(form)
    assert.equal(sent.at(-1)[1].dockerfile_location, expected)
  }
}).catch(e => { console.error(e); process.exit(1) })

const row = {}
const fields = { build_pack: {}, is_static: { closest: () => row }, ports_exposes: {}, publish_directory: {} }
for (const [key, value, port, hidden, checked] of [
  ['build_pack', 'railpack', '3000', false, false],
  ['is_static', true, '80', false, true],
  ['build_pack', 'railpack', '80', false, true],
  ['is_static', false, '3000', false, false],
  ['build_pack', 'static', '80', true, false],
  ['build_pack', 'nixpacks', '3000', false, false],
]) {
  fields[key][key === 'is_static' ? 'checked' : 'value'] = value
  ctx.buildPackDefaults(fields, fields[key])
  assert.equal(fields.ports_exposes.value, port)
  assert.equal(row.hidden, hidden)
  assert.equal(!!fields.is_static.checked, checked)
  if (key === 'is_static') assert.equal(fields.publish_directory.value, checked ? '/dist' : '')
}

assert.equal(ctx.savedPalette({themeColor:'#16a34a',customMode:'light'}).join(','), '#e7efeb,#daf0e2,#16a34a,#f3f7f5')
assert.equal(ctx.savedPalette({customTheme:'#123,#456'}).length, 0)

assert.match(ctx.clonePrompt('/api/ui/project/p/environment/e/clone').Text, /source resources are stopped/)
assert.match(ctx.clonePrompt('/api/v1/applications/a/clone').Title, /this resource/)

assert.equal(ctx.composePaths('/', '').full, '/docker-compose.yaml')
assert.equal(ctx.composePaths('/apps/api/', 'apps/api/compose.yaml').fix, '/compose.yaml')
assert.equal(ctx.composePaths('/app', '/apps/compose.yaml').fix, '')

const cleanup = { checked: false }
const actions = [['cleanup', cleanup]]
assert.equal(ctx.checkedActions(actions).cleanup, false)
cleanup.checked = true
assert.equal(ctx.checkedActions(actions).cleanup, true)

const listPanel = { style: {}, scrollHeight: 400 }
const anchor = { left: 400, width: 150, top: 480, bottom: 520 }
const listButton = { nextElementSibling: listPanel, getBoundingClientRect: () => anchor }
ctx.positionList(listButton, 550, 500)
assert.equal(listPanel.style.bottom, '74px')
assert.equal(listPanel.style.left, '284px')
anchor.top = 60
anchor.bottom = 100
ctx.positionList(listButton, 550, 500)
assert.equal(listPanel.style.top, '104px')
assert.equal(listPanel.style.bottom, 'auto')

Object.assign(ctx, { location: {}, URLSearchParams, values: () => ({ search: 'PORT', literal: false, runtime: true }) })
ctx.query({})
assert.equal(ctx.location.search.toString(), 'search=PORT&runtime=true')

for (const line of ['name: "app"', 'FROM alpine', 'PORT=8000', '{"ok": true}', 'echo $HOST # test']) {
  const result = ctx.tokens(line)
  assert.ok(result.some(t => t.className))
  assert.equal(result.map(t => t.textContent ?? t).join(''), line)
}

const digestHex = 'af'.repeat(32)
for (const [raw, manual, want, result] of [
  ['nginx:stable', '', 'nginx', 'stable'],
  ['nginx', '', 'nginx', ''],
  ['registry.io:5000/web', '', 'registry.io:5000/web', ''],
  ['registry.io:5000/web:v1', '', 'registry.io:5000/web', 'v1'],
  ['nginx:stable', 'latest', 'nginx:stable', 'latest'],
  ['nginx:stable', digestHex, 'nginx:stable', digestHex],
  ['nginx@sha256:' + digestHex, '', 'nginx', digestHex],
  ['ghcr.io/a/web:stable@sha256:' + digestHex, '', 'ghcr.io/a/web:stable', digestHex],
  ['nginx:sha256:' + digestHex, '', 'nginx:sha256:' + digestHex, '']
]) {
  const name = { value: raw }, tag = { value: manual }
  ctx.splitImageName(name, tag)
  assert.equal(name.value, want)
  assert.equal(tag.value, result)
}

{
  const trigger = {}, field = { value: 'draft', parentElement: { querySelector: () => trigger } }
  let badge
  const current = { querySelectorAll: () => [{ dataset: { statusFor: 'db' }, replaceWith(el) { badge = el } }], querySelector: () => field }
  for (const disabled of [true, false]) {
    const next = { querySelector: key => key.includes('status-for') ? 'updated' : { disabled, value: 'server' } }
    ctx.refreshStatus(current, next)
    assert.equal(badge, 'updated')
    assert.equal(field.value, 'draft')
    assert.equal(trigger.disabled, disabled)
    assert.equal(field.disabled, disabled)
  }
}

const mount = { value: '/config//app' }, host = { defaultValue: '/data/app' }
ctx.fileMountPath({ elements: { mount_path: mount, fs_preview: host } })
assert.equal(host.value, '/data/app/config/app')
mount.value = '../escape'
mount.oninput()
assert.equal(host.value, '')

assert.equal(ctx.savedPalette({themeColor: 'invalid'}).length, 0)
const css = require('node:fs').readFileSync('assets/app.css', 'utf8')
assert.match(css, /\[role=option\] {[^}]*text-align: left/)
assert.match(css, /\.brand > a:first-child {[^}]*min-width: 0/)
assert.match(css, /\.brand > a > span {[^}]*text-overflow: ellipsis/)
assert.match(css, /\.brand > a \+ a {[^}]*flex: none/)
const sendStart = source.indexOf('async function send(')
const proxy = {
  document: { documentElement: { dataset: { team: '0' } } }, FormData: class {},
  fetch: async () => ({ ok: false, status: 502, json: async () => { throw new Error('proxy error') } })
}
require('node:vm').runInNewContext(source.slice(sendStart, source.indexOf('\n}', sendStart) + 2), proxy)
proxy.send('POST', '/api/ui/test').then(reply => {
  assert.equal(reply.ok, false)
  assert.equal(ctx.explain(reply.data), 'Jangada did not receive a response. Please try again.')
}).catch(e => { console.error(e); process.exitCode = 1 })

{
  let change, link
  const style = { dataset: {} }
  const form = { elements: { use_path_style_endpoint: style }, dataset: {} }
  const endpoint = { name: 'endpoint', closest: key => key === 'form' && form }
  style.closest = endpoint.closest
  const start = source.indexOf("document.addEventListener('change', e => {", source.indexOf('function splitImageName('))
  require('node:vm').runInNewContext(source.slice(start, source.indexOf('\n})', start) + 3), {
    document: { addEventListener: (_, fn) => change = fn }, URL, conditions() {}
  })
  const update = value => { endpoint.value = value; change({ target: endpoint }) }
  update('s3.oss-ap-southeast-1.aliyuncs.com')
  assert.equal(style.checked, false)
  update('https://minio.internal')
  assert.equal(style.checked, true)
  change({ target: style })
  update('s3.oss-ap-southeast-1.aliyuncs.com')
  assert.equal(style.checked, true)

  ctx.$ = $
  ctx.$$ = () => []
  ctx.el = (tag, props) => ({ ...el(tag, props), append(child) { link = child } })
  ctx.toast('Blocked. Configure allowed internal targets: https://example.org/settings/advanced#endpoint-section', true)
  assert.equal(link.href, '/settings/advanced#endpoint-section')
  assert.equal(link.textContent, 'Configure allowed internal targets')
}
