const assert = require('node:assert/strict')
const js = require('node:fs').readFileSync('assets/app.js', 'utf8')
const vm = require('node:vm')
const requests = []
let ok = false, closed = 0, errors = 0
const context = {
  values: f => ({ ...f.fields }), initial: new WeakMap(), dirty: true,
  $$: (key, form) => key === 'input[type=file]' && form.files ? [form] : [],
  send: async (method, url, data) => { requests.push({ method, url, data }); return { ok, data: {}, status: ok ? 200 : 422 } },
  icon: name => name, toast: () => errors++, explain: () => 'validation failed', refresh: () => closed++,
  document: { dispatchEvent() {}, createElement: () => ({ remove() {} }) },
  CustomEvent: class {}, FormData, crypto: { randomUUID: () => 'id' }
}
for (const name of ['submit', 'after', 'showConfirm']) {
  const from = js.indexOf('async function ' + name + '(')
  vm.runInNewContext(js.slice(from, js.indexOf('\n}', from) + 2), context)
}
const start = js.indexOf('function conditions(')
vm.runInNewContext(js.slice(start, js.indexOf('\n}', start) + 2), context)
async function test() {
  const form = { dataset: { method: 'PATCH', action: '/envs' }, fields: { comment: 'edited' },
    getAttribute(k) { return this[k] }, setAttribute(k, v) { this[k] = v }, removeAttribute(k) { delete this[k] }, append() {} }
  await context.submit(form)
  assert.equal(closed, 0)
  assert.equal(errors, 1)
  assert.equal(context.dirty, true)
  ok = true
  await context.submit(form)
  assert.equal(closed, 1)
  assert.equal(context.dirty, false)

  form.dataset = { method: 'POST', action: '/imports', upload: '/uploads', body: '{"source":"upload"}' }
  form.fields = {}
  form.files = []
  await context.submit(form)
  assert.equal(requests.length, 2)
  form.files = [new File(['SELECT 1;'], 'test.sql')]
  await context.submit(form)
  assert.equal(requests[2].url, '/uploads')
  assert.equal(requests[2].data.get('upload_id'), 'id')
  assert.equal(requests[3].data.upload_id, 'id')
  ok = false
  await context.submit(form)
  assert.equal(requests.length, 5)
  assert.equal(requests.at(-1).url, '/uploads')
  assert.equal(form.getAttribute('aria-busy'), undefined)
  ok = true
  for (const source of ['server', 's3']) {
    const other = { ...form, files: null, fields: { path: 'current.sql' },
      dataset: { method: 'POST', action: '/imports', body: JSON.stringify({source}) } }
    await context.submit(other)
    assert.deepEqual(JSON.parse(JSON.stringify(requests.at(-1).data)), { path: 'current.sql', source })
  }
  const server = { ...form, files: null, fields: {}, elements: {path: {}}, dataset: {method:'POST', action:'/api/v1/databases/test/imports', body:'{"source":"server"}'} }
  context.$$ = selector => selector === 'form[data-body]' ? [server] : []
  await context.submit({...server, fields:{path:'/tmp/checked.sql'}, dataset:{method:'POST', action:'/api/ui/databases/test/check-file'}})
  assert.equal(server.elements.path.value,'/tmp/checked.sql')
  const note = {}
  server.querySelector = () => note
  server.elements.sqlite_database = {value:'app.db', options:[{value:'app.db'},{value:'cache.db'}]}
  context.conditions(server)
  assert.match(note.textContent, /sqlite\/app.db/)
  await context.submit({...server, fields:{path:'/tmp/sqlite-backup-cache.db-123.gz'}, dataset:{method:'POST', action:'/api/ui/databases/test/check-file'}})
  assert.equal(server.elements.sqlite_database.value, 'cache.db')
  assert.match(note.textContent, /sqlite\/cache.db/)
  server.elements.sqlite_database.value = '/etc/passwd'
  context.conditions(server)
  assert.equal(note.hidden,true)
  delete server.elements.sqlite_database
  server.elements.keep_owners = {}
  context.conditions(server)
  assert.match(note.textContent, /--no-owner --no-acl/)
  server.fields.keep_owners = true
  context.conditions(server)
  assert.doesNotMatch(note.textContent, /--no-owner/)
  delete server.elements.keep_owners
  server.elements.restore_mysql_users = {}
  server.fields.dump_all = true
  context.conditions(server)
  assert.match(note.textContent, /awk/)
  server.fields.restore_mysql_users = true
  context.conditions(server)
  assert.equal(note.hidden,true)
  const count = requests.length
  server.fields.path = '/tmp/changed.sql'
  await context.submit(server)
  assert.equal(requests.length,count)
  server.fields.path = '/tmp/sqlite-backup-cache.db-123.gz'
  await context.submit(server)
  assert.equal(requests.length,count+1)
  ok = false
  const saved = { discord_enabled: false, discord_ping_enabled: true, deployment_failure_discord_notifications: true }
  const boxes = Object.keys(saved).map(name => ({name, checked: !saved[name]}))
  context.$$ = selector => selector === 'input[type=checkbox]' ? boxes : []
  form.dataset = {method:'PATCH', action:'/api/v1/notifications/discord'}
  context.initial.set(form, saved)
  form.fields = Object.fromEntries(boxes.map(box => [box.name, box.checked]))
  await context.submit(form)
  for (const box of boxes) assert.equal(box.checked, saved[box.name])

  context.$$ = () => []
  const challenge = {
    dataset: {method: 'POST', action: '/api/ui/two-factor'}, fields: {code: '123456'},
    getAttribute(key) { return this[key] }, setAttribute(key, value) { this[key] = value },
    removeAttribute(key) { delete this[key] }
  }
  const before = requests.length
  await context.submit(challenge)
  ok = true
  await Promise.all([context.submit(challenge), context.submit(challenge)])
  await context.submit(challenge)
  assert.equal(requests.length, before + 2)

  let change
  context.document.addEventListener = (_, handler) => { change = handler }
  context.conditions = () => {}
  context.URL = URL
  const from = js.indexOf("document.addEventListener('change', e => {")
  vm.runInNewContext(js.slice(from, js.indexOf('\n})', from) + 3), context)
  const style = {dataset: {}, checked: true}
  const storage = {dataset: {}, elements: {use_path_style_endpoint: style}}
  style.closest = selector => selector === 'form' ? storage : null
  const endpoint = {name: 'endpoint', value: 's3.oss-ap-southeast-1.aliyuncs.com', closest: style.closest}
  change({target: endpoint})
  assert.equal(style.checked, false)
  endpoint.value = 'https://minio.example.com'
  change({target: endpoint})
  assert.equal(style.checked, true)
  change({target: style})
  endpoint.value = 'https://bucket.myqcloud.com'
  change({target: endpoint})
  assert.equal(style.checked, true)

  let focused, submitted = 0
  const inputs = [], steps = []
  context.document.body = { dataset: {}, append() {} }
  context.el = (tag, props) => {
    const node = { ...props, setAttribute() {}, append() {}, showModal() {}, close() {}, replaceWith() {}, focus() { focused = this } }
    if (tag === 'input') inputs.push(node)
    if (tag === 'form') steps.push(node)
    return node
  }
  ok = true
  const event = { preventDefault() {}, stopPropagation() {} }
  await context.showConfirm({}, { Label: 'Email', Value: 'user@example.test', Password: true }, () => submitted++)
  assert.deepEqual(inputs.map(i => i.type), ['text'])
  inputs[0].value = 'user@example.test'
  await steps[0].onsubmit(event)
  assert.equal(focused.type, 'password')
  assert.equal(submitted, 0)
  focused.value = 'test'
  await steps[1].onsubmit(event)
  assert.equal(requests.at(-1).url, '/api/ui/confirm-password')
  assert.equal(submitted, 1)
}
test().catch(e => { console.error(e); process.exitCode = 1 })

async function searchChoice() {
  let render, result, posts = 0
  const dialog = { dataset: { scope: 'global' } }
  const choice = { url: '/new?type=mongodb', create: '/api/v1/databases/mongodb', body: { submission: 'one' }, then: '/database/{uuid}' }
  const ctx = {
    searching: null, clearTimeout() {}, setTimeout(fn) { render = fn }, location: {},
    $$: () => [], $: name => name === '.results' ? { replaceChildren(row) { result = row } } : {},
    el: (_, props, ...children) => ({ ...props, children }),
    async send(method, path, body) {
      if (method === 'GET') return { data: { items: [choice] } }
      assert.equal(method, 'POST')
      assert.equal(path, choice.create)
      assert.equal(body, choice.body)
      posts++
      return { ok: true, data: { uuid: 'created' } }
    }
  }
  const start = js.indexOf('function search(')
  vm.runInNewContext(js.slice(js.indexOf('const fill ='), js.indexOf('\n', js.indexOf('const fill ='))) + '\n' + js.slice(start, js.indexOf('\n}', start) + 2), ctx)
  ctx.search({ value: 'new mongodb', closest: () => dialog })
  await render()
  assert.equal(posts, 0)
  const click = () => result.children[0].onclick({ preventDefault() {} })
  await Promise.all([click(), click()])
  assert.equal(posts, 1)
  assert.equal(ctx.location.href, '/database/created')
}
searchChoice().catch(e => { console.error(e); process.exitCode = 1 })
