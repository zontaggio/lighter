// Forms, dialogs, menus, and live pages. The markup says what to do in data attributes: see ui.html.
const $ = (sel, root = document) => root.querySelector(sel)
const $$ = (sel, root = document) => [...root.querySelectorAll(sel)]
const el = (tag, props = {}, ...children) => {
  const node = Object.assign(document.createElement(tag), props)
  node.append(...children)
  return node
}

// icon draws a symbol of icons.svg, like the templates do.
function icon(name) {
  const ns = 'http://www.w3.org/2000/svg'
  const svg = document.createElementNS(ns, 'svg'), use = document.createElementNS(ns, 'use')
  svg.setAttribute('class', 'icon')
  svg.setAttribute('aria-hidden', 'true')
  use.setAttribute('href', document.documentElement.dataset.icons + '#' + name)
  svg.append(use)
  return svg
}

// Import a theme saved by earlier versions once, before a preference cookie exists.
function savedPalette(storage) {
  const colors = (storage.customTheme || '').split(/[\s,]+/).filter(Boolean)
  const hex = /^#[a-f0-9]{6}$/i
  if (colors.length === 4 && colors.every(v => hex.test(v))) return colors
  const accent = storage.themeColor
  if (!hex.test(accent)) return []
  const mix = (base, weight) => '#' + [1, 3, 5].map(i => {
    const channel = value => parseInt(value.slice(i, i + 2), 16)
    return Math.round(channel(base) * (1 - weight) + channel(accent) * weight).toString(16).padStart(2, '0')
  }).join('')
  return storage.customMode === 'light'
    ? [mix('#f4f4f5', .06), mix('#ffffff', .16), accent, mix('#fafafa', .03)]
    : [mix('#0c0c0e', .1), mix('#1c1c1f', .3), accent, mix('#0f0f11', .12)]
}

try {
  if (!/(^|; *)theme=/.test(document.cookie) && localStorage.theme === 'custom') {
    const colors = savedPalette(localStorage)
    if (colors.length) {
      const fields = ['sidebar', 'selected', 'accent', 'background', 'theme']
      colors.concat('custom').forEach((value, i) => { document.cookie = fields[i] + '=' + value + '; Path=/; Max-Age=31536000; SameSite=Lax' })
      if (/(^|; *)theme=custom/.test(document.cookie)) location.reload()
    }
  }
} catch { /* Storage may be unavailable in private browsing. */ }

// ---- messages

function toast(text, bad, persistent = false) {
  const box = $('#toasts')
  // An open dialog hides everything behind it from screen readers, so the message goes into the dialog.
  const top = $$('dialog[open]').pop() || document.body
  if (box.parentElement !== top) top.append(box)
  const node = el('div', { className: 'toast', textContent: text })
  const target = '/settings/advanced#endpoint-section'
  if (bad && typeof text === 'string' && text.includes(target) && text.includes("Configure allowed internal targets:")) {
    node.textContent = text.slice(0, text.indexOf('Configure allowed internal targets:'))
    node.append(el('a', { href: target, textContent: 'Configure allowed internal targets' }))
  }
  node.setAttribute('role', bad ? 'alert' : 'status')
  box.append(node)
  node.onclick = () => node.remove()
  if (persistent) {
    const dismiss = el('button', { type: 'button', className: 'plain', textContent: 'Dismiss' })
    node.append(dismiss)
    return
  }
  let timer
  node.onmouseenter = () => clearTimeout(timer)
  node.onmouseleave = () => { timer = setTimeout(() => node.remove(), bad ? 9000 : 4500) }
  node.onmouseleave()
}
const later = sessionStorage.getItem('toast')
if (later) { sessionStorage.removeItem('toast'); addEventListener('DOMContentLoaded', () => toast(later)) }

// ---- requests

async function send(method, url, body) {
  let res
  try {
    if (method === 'POST' && ['/api/ui/user/passkeys', '/api/ui/passkeys/login', '/api/ui/passkeys/confirm'].includes(url)) {
      const reply = await send('GET', url + '/options')
      if (!reply.ok) return reply
      const options = reply.data.options
      const credential = options.rp
        ? await navigator.credentials.create({ publicKey: PublicKeyCredential.parseCreationOptionsFromJSON(options) })
        : await navigator.credentials.get({ publicKey: PublicKeyCredential.parseRequestOptionsFromJSON(options) })
      body = { ...body, credential: credential.toJSON() }
    }
  } catch {
    return { ok: false, data: { message: 'Passkey request cancelled or unavailable.' } }
  }
  try {
    res = await fetch(url, {
      method,
      headers: { 'X-Requested-With': 'Lighter', 'X-Page-Team': document.documentElement.dataset.team, Accept: 'application/json', ...(body instanceof FormData || body === undefined ? {} : { 'Content-Type': 'application/json' }) },
      body: body === undefined || body instanceof FormData ? body : JSON.stringify(body),
    })
  } catch {
    return { ok: false, data: { message: 'The server does not answer. Try again.' } }
  }
  const data = await res.json().catch(() => [502, 503, 504].includes(res.status)
    ? { message: 'Lighter did not receive a response. Please try again.' } : {})
  if (res.status === 401 && !document.body.classList.contains('plain-page')) location.href = '/login'
  return { ok: res.ok, status: res.status, data }
}

function explain(data, form) {
  const errors = data.errors && typeof data.errors === 'object' ? data.errors : {}
  const texts = (data.conflicts || []).map(c => c.message)
  for (const [name, list] of Object.entries(errors)) {
    const text = [].concat(list).join(' ')
    texts.push(text)
    const field = form && ($(`[name="${CSS.escape(name)}"]`, form) ||
      $(`[data-list="${CSS.escape(name.replace(/\.\d+$/, ''))}"] > button`, form))
    if (!field) continue
    field.setAttribute('aria-invalid', 'true')
    field.closest('.field')?.append(el('small', { className: 'error', textContent: text }))
  }
  return texts.length ? texts.join('\n') : data.message || 'That did not work.'
}

const fill = (text, data) => text.replace(/\{(\w+)\}/g, (_, k) => encodeURIComponent(data[k] ?? ''))

// after ends an action: it says what happened and opens the next page.
async function after(at, data) {
  if (data.knownHosts) {
    const field = $('textarea[name="git_ssh_known_hosts"]')
    field.value = data.knownHosts
    field.dispatchEvent(new Event('input', { bubbles: true }))
    field.focus()
    return toast(data.toast, false, data.persistent)
  }
  if (data.postFields && data.action) {
    const url = new URL(data.action)
    if (!['https:', 'http:'].includes(url.protocol)) return toast('Invalid destination.', true)
    const form = el('form', { method: 'post', action: url.href })
    for (const [name, value] of Object.entries(data.postFields)) form.append(el('input', { type: 'hidden', name, value }))
    document.body.append(form)
    HTMLFormElement.prototype.submit.call(form)
    return
  }
  const done = data.toast || at.dataset.done
  if (data.progress) return progress(data.progress)
  if (data.show) await show(data.show)
  const next = data.redirect || at.dataset.then
  if (at.dataset.pick) {
    pick(at.dataset.pick, data)
    at.closest('dialog')?.close()
  } else if (next === '-') {
  } else if (next) {
    if (done) sessionStorage.setItem('toast', done)
    const url = fill(next, data)
    if (url.split('#')[0] === location.pathname + location.search) location.reload()
    else location.href = url
    return
  } else await refresh(true)
  if (done) toast(done, false, data.persistent)
  document.dispatchEvent(new CustomEvent('done', { detail: { at, data } }))
}

// show opens a dialog with a value that the page does not show again, such as a new token.
function show(it) {
  $$('dialog[open]').forEach(d => d.close())
  const input = el(it.value.includes('\n') ? 'textarea' : 'input', { id: 'shown', readOnly: true, value: it.value })
  const copy = el('button', { type: 'button', textContent: 'Copy', onclick: async () => { input.select(); await navigator.clipboard?.writeText(it.value); copy.textContent = 'Copied' } })
  const dialog = el('dialog', {}, el('header', {}, el('h2', { id: 'shown-title', textContent: it.title })), el('p', { textContent: it.text }),
    el('div', { className: 'field' }, el('label', { htmlFor: 'shown', textContent: it.label }), el('div', { className: 'input' }, input, copy)),
    el('div', { className: 'end' }, el('button', { type: 'button', className: 'primary', textContent: 'Done', onclick: () => dialog.close() })))
  dialog.setAttribute('aria-labelledby', 'shown-title')
  document.body.append(dialog)
  dialog.showModal()
  return new Promise(done => { dialog.onclose = () => { document.body.append($('#toasts')); dialog.remove(); done() } })
}

// copyText also works on a page without HTTPS, where there is no clipboard object.
async function copyText(text) {
  if (navigator.clipboard) return navigator.clipboard.writeText(text)
  const area = el('textarea', { value: text })
  document.body.append(area)
  area.select()
  const copied = document.execCommand('copy')
  area.remove()
  if (!copied) throw new Error()
}

async function copyFrom(url, done) {
  try {
    const answer = await fetch(url)
    if (!answer.ok) throw new Error()
    await copyText(await answer.text())
    toast(done)
  } catch { toast('Could not copy the list.', true) }
}

async function act(button, extra) {
  const d = button.dataset
  button.setAttribute('aria-busy', 'true')
  const body = { ...(d.body ? JSON.parse(d.body) : {}), ...extra }
  if (button.form && d.action.endsWith('/validate')) {
    const before = initial.get(button.form)
    for (const [k, v] of Object.entries(values(button.form))) if (v !== before[k]) body[k] = v
  }
  if (d.action === '/api/ui/settings/email/test') {
    const form = $('form[data-action="/api/v1/settings/email"]')
    if (form) {
      const fields = values(form)
      const changed = Object.fromEntries(Object.entries(fields).filter(([k, v]) => initial.get(form)?.[k] !== v))
      if (Object.keys(changed).length) {
        const saved = await send('PATCH', form.dataset.action, changed)
        if (!saved.ok) {
          button.removeAttribute('aria-busy')
          toast(explain(saved.data, form), true)
          return false
        }
        initial.set(form, fields)
      }
    }
  }
  const res = await send(d.method, d.action, d.method === 'DELETE' && !Object.keys(body).length ? undefined : body)
  button.removeAttribute('aria-busy')
  if (!res.ok) toast(explain(res.data), true)
  else if (res.data?.valid === false) toast(res.data.message, true)
  else if (res.data?.valid && button.form && Object.keys(body).length) toast(res.data.toast || res.data.message)
  else await after(button, res.data)
  return res.ok
}

// ---- pages

let dirty = false
const busy = () => dirty || $('dialog[open], [data-terminal], [data-source]') || $('[aria-expanded=true]') || document.activeElement?.matches?.('input,textarea')

// refresh loads the page again and replaces its content, without a flash and without losing the place.
async function refresh(force) {
  if (!force && busy() && !$('[data-status-for]')) return
  const res = await fetch(location.href, { headers: { Accept: 'text/html', 'X-Page-Team': document.documentElement.dataset.team } })
  if (res.redirected) return void (location.href = res.url)
  if (!res.ok) return
  const next = new DOMParser().parseFromString(await res.text(), 'text/html')
  if (!force && busy()) return refreshStatus(document, next)
  document.body.append($('#toasts'))
  $$('dialog[open]').forEach(d => d.close())
  for (const { name, value } of next.documentElement.attributes) document.documentElement.setAttribute(name, value)
  for (const name of ['style', 'data-theme']) if (!next.documentElement.hasAttribute(name)) document.documentElement.removeAttribute(name)
  for (const sel of ['main', 'body > nav', '.body > header']) {
    const old = $(sel), now = $(sel, next)
    if (old && now) old.replaceWith(now)
  }
  document.title = next.title
  dirty = false
  start()
}

// Keep drafts and focused controls intact during a status broadcast.
function refreshStatus(current, next) {
  for (const el of current.querySelectorAll('[data-status-for]')) {
    const replacement = next.querySelector('[data-status-for="' + CSS.escape(el.dataset.statusFor) + '"]')
    if (replacement) el.replaceWith(replacement)
  }
  for (const name of ['enable_ssl', 'ssl_mode']) {
    const selector = 'form[data-action^="/api/ui/databases/"] [name="' + name + '"]'
    const field = current.querySelector(selector), updated = next.querySelector(selector)
    if (!field || !updated) continue
    field.disabled = updated.disabled
    const trigger = field.parentElement.querySelector('button')
    if (trigger) trigger.disabled = updated.disabled
  }
}

// ---- forms

const initial = new WeakMap()

function values(form) {
  const out = {}
  for (const f of $$('[name]', form)) {
    if (f.disabled || f.type === 'file' || f.type === 'radio' && !f.checked) continue
    out[f.name] = f.type === 'checkbox' ? f.checked : f.type === 'number' ? (f.value === '' ? null : Number(f.value)) : f.value
  }
  for (const group of $$('[data-many]', form)) out[group.dataset.many] = $$('input:checked', group).map(i => i.value)
  for (const list of $$('[data-list]', form)) out[list.dataset.list] = $$('[aria-selected=true]', list).map(o => o.dataset.value)
  // Indexed controls submit one array of objects, including unchanged siblings.
  for (const [key, value] of Object.entries(out)) {
    const match = /^(\w+)\[(\d+)\]\.(\w+)$/.exec(key)
    if (!match) continue
    const [, name, index, field] = match
    const list = out[name] ??= []
    const item = list[index] ??= {}
    item[field] = value
    delete out[key]
  }
  return out
}

function buildPackDefaults(fields, changed) {
  const { build_pack, is_static, ports_exposes, publish_directory } = fields
  if (changed === is_static) {
    ports_exposes.value = is_static.checked ? '80' : '3000'
    publish_directory.value = is_static.checked ? '/dist' : ''
  } else if (changed === build_pack) {
    const optional = ['railpack', 'nixpacks'].includes(build_pack.value)
    is_static.closest('.field').hidden = !optional
    if (!optional) is_static.checked = false
    if (build_pack.value === 'static') ports_exposes.value = '80'
    if (optional && !is_static.checked) ports_exposes.value = '3000'
  }
}

function clonePrompt(action) {
  return action.startsWith('/api/ui/project/')
    ? { Title: 'Clone with volume data?', Text: 'Running source resources are stopped while their volume data is copied.', Button: 'Clone' }
    : { Title: 'Clone this resource with its volume data?', Text: 'If the resource is running, it is stopped while its volume data is copied.', Button: 'Clone' }
}

function smartScan(button) {
  const form = button.form, results = button.nextElementSibling
  form.addEventListener('change', e => buildPackDefaults(form.elements, e.target))
  const source = () => Object.fromEntries(Object.entries(values(form)).filter(([k]) => k.startsWith('git_') || k.endsWith('_uuid') || k === 'base_directory'))
  const clear = () => results.replaceChildren()
  for (const event of ['input', 'change']) form.addEventListener(event, e => {
    if (Object.hasOwn(source(), e.target.name)) clear()
  })
  button.onclick = async () => {
    clear()
    const repo = source()
    const data = { ...JSON.parse(form.dataset.body), ...repo, build_pack: 'railpack', ports_exposes: '3000' }
    button.disabled = true
    results.textContent = 'Scanning repository…'
    try {
      const reply = await send('POST', '/api/ui/smart-scan/' + button.dataset.scan, data)
      if (JSON.stringify(source()) !== JSON.stringify(repo)) return
      clear()
      if (!reply.ok) return toast(explain(reply.data, form), true)
      const { build_pack, dockerfiles, compose, ports, examples } = reply.data
      const pack = form.elements.build_pack
      const setPack = name => choose($('[data-value="' + name + '"]', pack.closest('.listbox')))
      function files(label, paths, changed) {
        if (!paths?.length) return
        const select = el('select', {}, ...paths.map(path => el('option', { value: path, textContent: path })))
        select.onchange = () => changed(select.value)
        results.append(el('label', { className: 'field' }, label, select))
        return select
      }
      const docker = files('Dockerfile', dockerfiles, file => {
        setPack('dockerfile')
        form.elements.dockerfile_location.value = '/' + file
        form.elements.ports_exposes.value = ports[file] || 3000
      })
      const stack = files('Compose file', compose, file => {
        setPack('dockercompose')
        const input = form.elements.docker_compose_location
        input.value = '/' + file
        input.dispatchEvent(new Event('input', { bubbles: true }))
      })
      if (build_pack) setPack(build_pack)
      if (stack && pack.value === 'dockercompose') stack.onchange()
      if (docker && pack.value === 'dockerfile') docker.onchange()
      const example = files('Environment example', Object.keys(examples), file => { editor.value = examples[file] || '' })
      const editor = el('textarea', { value: examples[example?.value] || '', disabled: true, hidden: true, name: 'env_example' })
      if (example) {
        const check = el('input', { type: 'checkbox' })
        check.onchange = () => { editor.hidden = editor.disabled = !check.checked }
        results.append(el('label', {}, check, ' Import environment variables on creation'), editor)
      }
      if (!results.childElementCount) results.textContent = 'No Dockerfiles, Compose files or environment examples found.'
    } finally { button.disabled = false }
  }
}

async function submit(form, approved = false, automatic = false) {
  if (form.getAttribute('aria-busy')) return
  $$('.error', form).forEach(e => e.remove())
  $$('[aria-invalid]', form).forEach(e => e.removeAttribute('aria-invalid'))
  let body = values(form)
  if (automatic) body.automatic = true
  if (body.build_pack && body.build_pack !== 'dockercompose') delete body.docker_compose_location
  if (body.clone_volumes === true && !approved) return showConfirm(form, clonePrompt(form.dataset.action), () => submit(form, true))
  if (body.build_pack && body.build_pack !== 'dockerfile') delete body.dockerfile_location
  else if (Object.hasOwn(body, 'dockerfile_location') && body.build_pack === 'dockerfile' && !body.dockerfile_location) body.dockerfile_location = '/Dockerfile'
  const files = $$('input[type=file]', form)
  if (form.dataset.upload) {
    const file = files[0].files[0]
    if (!file) return toast('Choose a file.', true)
    const size = 4 * 1024 * 1024, count = Math.ceil(file.size / size)
    if (!count) return toast('Choose a non-empty file.', true)
    const id = crypto.randomUUID()
    const progress = document.createElement('progress')
    progress.max = count
    form.append(progress)
    form.setAttribute('aria-busy', 'true')
    try {
      for (let i = 0; i < count; i++) {
        const data = new FormData()
        data.append('file', file.slice(i * size, (i + 1) * size), file.name)
        data.set('upload_id', id)
        data.set('dztotalfilesize', file.size)
        data.set('dztotalchunkcount', count)
        data.set('dzchunkindex', i)
        const reply = await send('POST', form.dataset.upload, data)
        if (!reply.ok) return toast(explain(reply.data, form), true)
        progress.value = i + 1
      }
    } finally {
      progress.remove()
      form.removeAttribute('aria-busy')
    }
    body = { ...body, ...JSON.parse(form.dataset.body || '{}'), upload_id: id }
  } else if (files.length) {
    const data = new FormData()
    for (const [k, v] of Object.entries(body)) data.set(k, v ?? '')
    for (const f of files) for (const file of f.files) {
      if (!['avatar', 'icon'].includes(f.name)) { data.append(f.name, file); continue }
      if (file.size > 5120 * 1024 || !['image/jpeg', 'image/png', 'image/webp'].includes(file.type)) return toast('Choose a JPEG, PNG or WebP up to 5 MB.', true)
      try {
        const img = await createImageBitmap(file)
        const size = Math.min(img.width, img.height)
        if (Math.max(img.width, img.height) > 6000) { img.close(); return toast('Maximum dimensions are 6000 × 6000.', true) }
        const canvas = el('canvas', { width: 256, height: 256 })
        const ctx = canvas.getContext('2d')
        ctx.fillStyle = '#fff'
        ctx.fillRect(0, 0, 256, 256)
        ctx.drawImage(img, (img.width-size)/2, (img.height-size)/2, size, size, 0, 0, 256, 256)
        img.close()
        const blob = await new Promise(resolve => canvas.toBlob(resolve, 'image/jpeg', 0.8))
        data.append(f.name, blob, f.name + '.jpg')
      } catch { return toast('Unable to read the uploaded picture.', true) }
    }
    body = data
  } else {
    if (form.dataset.method === 'PATCH' && !('all' in form.dataset)) {
      const before = initial.get(form) || {}
      body = Object.fromEntries(Object.entries(body).filter(([k, v]) => JSON.stringify(v) !== JSON.stringify(before[k])))
      if (!Object.keys(body).length) return void (form.dataset.done && toast(form.dataset.done))
    }
    if (typeof body.is_static === 'string') {
      body.is_spa = body.is_static === 'spa'
      body.is_static = body.is_static !== 'false'
    }
    for (const key of Object.keys(body)) {
      if (!key.startsWith('metadata.')) continue
      body.metadata ??= {}
      body.metadata[key.slice(9)] = body[key]
      delete body[key]
    }
    for (const field of $$('[data-base64]', form)) {
      if (body[field.name]) body[field.name] = new TextEncoder().encode(body[field.name]).toBase64()
    }
    if (form.dataset.body) Object.assign(body, JSON.parse(form.dataset.body))
  }
  if (form.dataset.checkedPath && (form.dataset.checkedPath !== body.path || form.dataset.checkedStorage !== body.s3_storage_uuid)) {
    return toast('The backup location changed. Check the file again before importing.', true)
  }
  form.setAttribute('aria-busy', 'true')
  const res = await send(form.dataset.method, form.dataset.action, body)
  if (!res.ok || form.dataset.action !== '/api/ui/two-factor') form.removeAttribute('aria-busy')
  if (res.status === 423) return showConfirm(form, { Title: 'Confirm changes', Password: true, Text: res.data.message }, () => submit(form, approved))
  const old = res.data.conflict
  if (old) return showConfirm(form, { Title: 'Replace the DNS record?', Password: true, Text: res.data.message, Points: [`${old.current} becomes ${old.proposed}.`], Button: 'Replace' }, async () => {
    const res = await send('POST', form.dataset.action + '/replace', { ...body, record_id: old.record_id, current: old.current })
    if (res.ok) await after(form, res.data)
    else toast(explain(res.data, form), true)
  })
  if (!res.ok) {
    if (/^\/api\/v1\/(notifications\/|settings\/email)/.test(form.dataset.action)) {
      const saved = initial.get(form) || {}
      for (const box of $$('input[type=checkbox]', form)) {
        if (box.name in saved) box.checked = saved[box.name]
      }
    }
    return toast(explain(res.data, form), true)
  }
  if (form.dataset.action.endsWith('/check-file')) {
    const target = form.dataset.action.replace('/api/ui/', '/api/v1/').replace(/check-file$/, 'imports')
    for (const other of $$('form[data-body]')) {
      if (other.dataset.action === target && JSON.parse(other.dataset.body).source === (body.source || 'server')) {
        other.dataset.checkedPath = other.elements.path.value = body.path
        if (body.source === 's3') other.dataset.checkedStorage = other.elements.s3_storage_uuid.value = body.s3_storage_uuid
        const sqlite = other.elements.sqlite_database
        if (sqlite) {
          const base = body.path.split('/').pop()
          const match = [...sqlite.options].map(o => o.value).sort((a,b) => b.length - a.length)
            .find(name => base === name || base.startsWith(name + '.') || base.startsWith('sqlite-backup-' + name + '-'))
          if (match) sqlite.value = match
          conditions(other)
        }
      }
    }
  }
  dirty = false
  await after(form, res.data)
}

// pick gives a field of the page a record that was just made.
function pick(name, record) {
  const field = $(`main input[name="${name}"]`)
  const list = $('ul', field.parentElement)
  if (!$(`[data-value="${record.uuid}"]`, list)) {
    const option = el('li', { textContent: record.name, tabIndex: -1 })
    option.setAttribute('role', 'option')
    option.dataset.value = record.uuid
    list.append(option)
  }
  choose($(`[data-value="${record.uuid}"]`, list))
}

function choose(option) {
  if (option.closest('.many')) return toggle(option)
  const box = option.closest('.listbox'), field = $('input', box), button = $('button', box)
  $$('[role=option]', box).forEach(o => o.setAttribute('aria-selected', o === option))
  button.textContent = option.getAttribute('aria-label') || option.textContent
  field.value = option.dataset.value
  shut()
  button.focus()
  field.dispatchEvent(new Event('change', { bubbles: true }))
}

document.addEventListener('submit', e => {
  e.preventDefault()
  if ('query' in e.target.dataset) query(e.target)
  else submit(e.target)
})
document.addEventListener('input', e => {
  const form = e.target.form
  if (form?.dataset.action && !form.closest('dialog')) dirty = true
  if (form?.dataset.action) form.dataset.dirty = ''
  if (e.target.dataset.submits && e.target.value.length >= e.target.dataset.submits) submit(form)
  const field = e.target
  if (field.dataset.check) {
    clearTimeout(field.timer)
    const value = field.value
    field.timer = setTimeout(async () => {
      const res = await send('POST', field.dataset.check, { [field.name]: value })
      if (value !== field.value) return
      const anchor = field.closest('.editor') || field
      const note = anchor.nextElementSibling?.matches('output') ? anchor.nextElementSibling : el('output')
      note.textContent = res.data.message
      anchor.after(note)
    }, 350)
  }
  if ('projectFilter' in field.dataset) {
    const query = field.value.trim().toLowerCase()
    for (const link of $$('a', field.parentElement)) link.hidden = !link.textContent.toLowerCase().includes(query)
  }
  if ('filter' in e.target.dataset) filter(e.target)
  if ('findTiles' in e.target.dataset) findTiles(e.target)
  if ('search' in e.target.dataset) search(e.target)
})
function splitImageName(name, tag) {
  if (!tag || tag.value.trim()) return
  const raw = name.value.trim()
  const digest = raw.match(/^([^@]+)@sha256:([a-f0-9]{64})$/i)
  const match = digest || raw.match(/^([^@]+):([a-z0-9_][a-z0-9_.-]{0,127})$/i)
  if (!match || /\s/.test(match[1]) || !digest && match[1].lastIndexOf(":") > match[1].lastIndexOf("/")) return
  name.value = match[1]
  tag.value = match[2]
}

document.addEventListener('change', e => {
  const form = e.target.closest('form')
  if (e.target.closest('[data-abilities]')) abilities(e.target)
  if (!form) return
  form.dataset.dirty = ''
  conditions(form)
  if (e.target.name === 'docker_registry_image_name' && form.dataset.action?.endsWith('/applications/dockerimage')) splitImageName(e.target, form.elements.docker_registry_image_tag)
  const style = form.elements.use_path_style_endpoint
  if (e.target === style) style.dataset.manual = 'true'
  if (style && !style.dataset.manual && e.target.name === 'endpoint') {
    const endpoint = e.target.value.trim()
    const url = URL.parse(endpoint.includes('://') ? endpoint : 'https://' + endpoint)
    if (url) style.checked = !/(^|\.)(aliyuncs|myqcloud|volces|bytepluses)\.com$/i.test(url.hostname)
  }
  if (e.target.checked && form.elements.smtp_enabled && form.elements.resend_enabled) {
    if (e.target.name === 'smtp_enabled') form.elements.resend_enabled.checked = false
    if (e.target.name === 'resend_enabled') form.elements.smtp_enabled.checked = false
  }
  if ('auto' in form.dataset) submit(form)
  if ('query' in form.dataset) query(form)
})

function query(form) {
  location.search = new URLSearchParams(Object.entries(values(form)).filter(([, v]) => v !== '' && v !== false && v?.length !== 0))
}

function composePaths(base, file, fallback = 'docker-compose.yaml') {
  const parts = value => value.split('/').filter(Boolean).join('/')
  const dir = parts(base), path = parts(file) || fallback
  return { full: '/' + (dir ? dir + '/' : '') + path, fix: dir && path.startsWith(dir + '/') ? path.slice(dir.length) : '' }
}

function fileMountPath(form) {
  const { mount_path: mount, fs_preview: host } = form.elements
  if (!host || !mount) return
  const update = () => {
    host.value = /(^|\/)\.{1,2}(\/|$)/.test(mount.value) ? '' :
      [host.defaultValue, ...mount.value.split('/').filter(Boolean)].join('/')
  }
  mount.oninput = update
  update()
}

function repositoryPaths(form) {
  const file = form.elements.docker_compose_location || form.elements.dockerfile_location
  const base = form.elements.base_directory
  const fallback = file === form.elements.dockerfile_location ? 'Dockerfile' : 'docker-compose.yaml'
  if (!file || !base) return
  const note = el('small', { className: 'repository-path' })
  const field = file.closest('.field')
  if ($('.repository-path', field)) return
  field.append(note)
  function update() {
    const paths = composePaths(base.value, file.value, fallback)
    note.textContent = paths.full
    if (paths.fix) note.append(' · Base directory is repeated. ', el('button', {
      type: 'button', textContent: 'Use ' + paths.fix, onclick() {
        file.value = paths.fix
        file.dispatchEvent(new Event('input', { bubbles: true }))
      }
    }))
  }
  file.onblur = () => {
    file.value = '/' + (file.value.replace(/^\/+/, '') || fallback)
    update()
  }
  file.oninput = base.oninput = update
  update()
}

// Show the fields that depend on the value of another one.
function conditions(form) {
  const now = values(form)
  if (form.dataset.action?.endsWith('/imports')) {
    const fields = form.elements
    let preview = ''
    if (fields.sqlite_database && [...fields.sqlite_database.options].some(o => o.value === fields.sqlite_database.value)) {
      preview = "sqlite3 -bail '/var/lib/sqlite/" + fields.sqlite_database.value + "'"
    } else if (fields.keep_owners && !now.dump_all) {
      preview = 'pg_restore' + (now.keep_owners ? '' : ' --no-owner --no-acl') + (now.replace_existing ? ' --clean --if-exists' : '')
    } else if (fields.restore_mysql_users && now.dump_all && !now.restore_mysql_users) {
      preview = 'awk · Skip system databases and privileges'
    }
    let note = form.querySelector('[data-restore-preview]')
    if (!note && preview) {
      note = el('code', {})
      note.dataset.restorePreview = ''
      form.append(note)
    }
    if (note) {
      note.hidden = !preview
      note.textContent = preview
    }
  }
  for (const box of $$('[data-when]', form)) {
    const [name, wanted] = box.dataset.when.split('=')
    box.hidden = !wanted.split('|').includes(String(now[name]))
  }
}

// abilities keeps the permissions of a token consistent: root contains all others, and secrets need read.
function abilities(changed) {
  const box = changed.closest('[data-abilities]'), inputs = $$('input', box)
  if (changed.checked) {
    for (const i of inputs) if (i !== changed && (changed.value === 'root' || i.value === 'root')) i.checked = false
    if (changed.value === 'read:sensitive') inputs.find(i => i.value === 'read').checked = true
  } else if (changed.value === 'read') inputs.filter(i => i.value === 'read:sensitive').forEach(i => { i.checked = false })
  summary(box)
}
function summary(box) {
  const list = $$('input:checked', box).map(i => i.value).sort().map(v => v.split(':').map(w => w[0].toUpperCase() + w.slice(1)).join(' '))
  $('button', box).textContent = list.length ? 'Selected permissions: ' + list.join(', ') : 'Select permissions'
}

// chips show the chosen options of a list, each with a button that takes it out.
function chips(box) {
  const selected = $$('[aria-selected=true]', box)
  const trigger = $(':scope > button', box)
  trigger.dataset.placeholder ??= trigger.textContent
  trigger.textContent = selected.length > 2 ? selected.length + ' selected' :
    selected.map(o => o.textContent).join(', ') || trigger.dataset.placeholder
  $('.chips', box).replaceChildren(...selected.map(o => {
    const button = el('button', { type: 'button', textContent: o.textContent + ' ×', onclick: () => toggle(o) })
    button.setAttribute('aria-label', 'Remove ' + o.textContent)
    return button
  }))
}
function toggle(option) {
  option.setAttribute('aria-selected', option.getAttribute('aria-selected') !== 'true')
  chips(option.closest('.listbox'))
  const form = option.closest('form')
  if (form && 'query' in form.dataset) return query(form)
  if (form) form.dataset.dirty = ''
  dirty = true
}

function filter(field) {
  const text = field.value.toLowerCase()
  const box = field.closest('.search').nextElementSibling
  let shown = 0
  for (const row of $$('tbody tr:not(.group)', box)) {
    row.hidden = !(row.textContent + ' ' + (row.dataset.find || '')).toLowerCase().includes(text)
    shown += !row.hidden
  }
  const empty = box?.nextElementSibling
  if (empty?.hasAttribute('data-filter-empty')) empty.hidden = shown > 0
}

// One field filters all tiles of the page. A section without tiles goes away.
function findTiles(field) {
  const words = field.value.toLowerCase().split(/\s+/).filter(Boolean)
  let shown = 0
  for (const list of $$('#main .tiles')) {
    let some = 0
    for (const tile of list.children) {
      const text = (tile.textContent + ' ' + tile.dataset.find).toLowerCase()
      tile.hidden = !words.every(word => text.includes(word))
      some += !tile.hidden
    }
    list.closest('section').hidden = !some
    shown += some
  }
  $('[data-no-tiles]').hidden = shown > 0
}

function since(date) {
  const minutes = Math.round((Date.now() - date) / 60000)
  if (minutes < 1) return 'just now'
  const [n, unit] = minutes < 60 ? [minutes, 'minute'] : minutes < 1440 ? [Math.round(minutes / 60), 'hour'] : [Math.round(minutes / 1440), 'day']
  return new Intl.RelativeTimeFormat('en', { style: 'narrow' }).format(-n, unit)
}

let searching
function search(field) {
  clearTimeout(searching)
  const dialog = field.closest('dialog')
  const results = $('.results', dialog)
  const local = dialog.dataset.scope === 'page'
  const value = field.value
  const links = new Map()
  for (const a of $$('#main nav a')) links.set(a.textContent.trim(), a.href)
  for (const h of $$('#main h2, #main h3')) {
    const label = h.textContent.trim()
    if (!label || links.has(label)) continue
    h.id ||= 'section-' + links.size
    links.set(label, '#' + h.id)
  }
  const hint = $('small', dialog)
  hint.hidden = !links.size
  hint.textContent = local ? 'This page · Tab for global search' : 'Everywhere · Tab for this page'
  const empty = $('[data-no-results]', dialog)
  empty.hidden = true
  results.replaceChildren()
  searching = setTimeout(async () => {
    const items = local ? Array.from(links, ([name,url]) => ({ name, url, note: document.title }))
      .filter(i => i.name.toLowerCase().includes(value.toLowerCase()))
      : (await send('GET', '/api/ui/search?q=' + encodeURIComponent(value))).data.items || []
    if (value !== field.value || local !== (dialog.dataset.scope === 'page')) return
    empty.hidden = !value.trim() || items.length > 0
    results.replaceChildren(...items.map(i =>
      el('li', {}, el('a', { href: i.url, onclick: async e => {
        if (i.create) {
          e.preventDefault()
          if (i.pending) return
          i.pending = true
          const reply = await send('POST', i.create, i.body)
          i.pending = false
          if (!reply.ok) return toast(explain(reply.data), true)
          location.href = fill(i.then, reply.data)
          return
        }
        if (!i.url.startsWith('#')) return
        dialog.close()
        if (i.url === '#new-team') { e.preventDefault(); $('[data-opens=new-team]').click() }
      } }, el('strong', { textContent: i.name }), el('small', { textContent: ' ' + i.note })))))
  }, local ? 0 : 120)
}

// ---- menus and lists

// A fixed list can extend outside a scrolling table or dialog.
function positionList(button, height = innerHeight, width = innerWidth) {
  const list = button.nextElementSibling
  const r = button.getBoundingClientRect()
  const above = height - r.bottom < Math.min(120, list.scrollHeight) && r.top > height - r.bottom
  const size = Math.min(width - 16, Math.max(208, r.width))
  Object.assign(list.style, {
    position: 'fixed', minWidth: '0', width: size + 'px', margin: '0',
    left: Math.max(8, Math.min(r.left, width - size - 8)) + 'px',
    top: above ? 'auto' : r.bottom + 4 + 'px',
    bottom: above ? height - r.top + 4 + 'px' : 'auto',
    maxHeight: Math.max(0, Math.min(320, (above ? r.top : height - r.bottom) - 12)) + 'px',
  })
}

function followList(event) {
  const button = $('.listbox > [aria-expanded=true], .logtools .menu > [aria-expanded=true]')
  if (button && event.target !== button.nextElementSibling) positionList(button)
}
addEventListener('scroll', followList, true)
addEventListener('resize', followList)

function shut(except) {
  for (const b of $$('.menu > [aria-expanded=true], .listbox > [aria-expanded=true]')) {
    if (b === except) continue
    b.setAttribute('aria-expanded', 'false')
    $(':scope > div, :scope > ul', b.parentElement).hidden = true
  }
}

document.addEventListener('click', e => {
  const t = e.target.closest('button, a, summary, [role=option]')
  const opener = t?.matches('.menu > button, .listbox > button') ? t : null
  if (!e.target.closest('[aria-expanded=true] + *')) shut(opener)
  if (!t) return
  const d = t.dataset
  if (t.matches('a[href="/changelog"]') && !e.metaKey && !e.ctrlKey && !e.shiftKey) {
    e.preventDefault()
    shut()
    const dialog = el('dialog', { ariaLabel: 'What’s new' })
    const close = el('button', { textContent: 'Close', onclick: () => dialog.close() })
    const contents = el('div', { textContent: 'Loading…' })
    dialog.append(close, contents)
    dialog.onclose = () => { document.body.append($('#toasts')); dialog.remove() }
    document.body.append(dialog)
    dialog.showModal()
    fetch(t.href).then(r => r.text()).then(html => {
      const page = new DOMParser().parseFromString(html, 'text/html')
      const main = $('main#main', page)
      if (!main) throw new Error()
      contents.replaceChildren(...main.childNodes)
      start(contents)
    }).catch(() => { contents.textContent = 'Could not load release notes.' })
    return
  }
  if ('copy' in d) {
    const input = t.previousElementSibling
    input.select()
    navigator.clipboard?.writeText(input.value).then(() => { t.textContent = 'Copied' }, () => toast('Copy the selected text manually.', true))
    return
  }
  if (opener) {
    const list = $(':scope > div, :scope > ul', t.parentElement)
    list.hidden = t.getAttribute('aria-expanded') === 'true'
    t.setAttribute('aria-expanded', !list.hidden)
    if (!list.hidden) {
      if (list.matches('[role=listbox]') || t.closest('.logtools')) positionList(t)
      const filter = $('[data-project-filter]', list)
      if (filter) {
        filter.value = ''
        filter.dispatchEvent(new Event('input', { bubbles: true }))
        filter.focus()
      } else $('[aria-selected=true]', list)?.focus()
    }
    return
  }
  if (t.matches('[role=option]')) return choose(t)
  if (t.closest('.menu')) shut()
  if (t.matches('nav summary')) setTimeout(() => {
    document.cookie = 'menu=' + $$('nav details[open]').map(group => group.dataset.menu).join('.') + ';path=/;max-age=31536000;samesite=lax'
  })
  if ('close' in d) t.closest('dialog').close()
  if (d.copy) copyFrom(d.copy, d.done)
  if ('nav' in d && document.body.classList.toggle('nav-open')) $('body > nav a')?.focus()
  if ('fold' in d) {
    const box = t.nextElementSibling
    box.hidden = !box.hidden
    t.setAttribute('aria-expanded', !box.hidden)
  }
  if ('reveal' in d) {
    const input = t.previousElementSibling
    input.type = input.type === 'password' ? 'text' : 'password'
  }
  if ('themeSwitch' in d) {
    const dark = getComputedStyle(document.documentElement).colorScheme === 'dark' || matchMedia('(prefers-color-scheme: dark)').matches && !document.documentElement.dataset.theme
    const theme = document.documentElement.dataset.theme === 'dark' || dark ? 'light' : 'dark'
    if (document.documentElement.dataset.theme === 'custom') document.documentElement.removeAttribute('style')
    document.documentElement.dataset.theme = theme
    document.cookie = `theme=${theme};path=/;max-age=31536000;samesite=lax`
  }
  if (d.opens) {
    // The page keeps a dialog in a template, so its fields are fresh each time.
    const dialog = document.getElementById(d.opens).content.firstElementChild.cloneNode(true)
    dialog.onclose = () => { document.body.append($('#toasts')); dialog.remove() }
    if (d.opens.startsWith('cloud-script-')) {
      const form = $('form[data-action]', dialog)
      send('GET', form.dataset.action).then(res => {
        if (!res.ok) return toast(explain(res.data), true)
        form.elements.script.value = res.data.script
        document.body.append(dialog)
        start(dialog)
        dialog.showModal()
      })
      return
    }
    document.body.append(dialog)
    start(dialog)
    dialog.showModal()
    if (d.opens === 'search') {
      const field = $('[data-search]', dialog)
      field.focus()
      search(field)
    }
  }
  if (d.then && !d.action && t.type === 'button') location.href = d.then
  if (d.confirm) showConfirm(t, JSON.parse(d.confirm))
  else if (d.action && t.type === 'button') act(t)
})
document.addEventListener('keydown', e => {
  if ((e.ctrlKey || e.metaKey) && e.key === 'f' && !e.target.matches('[data-logfilter]')) {
    const filter = $('[data-logfilter]')
    if (filter) { e.preventDefault(); filter.focus(); filter.select(); return }
  }
  if (e.key === 'Escape') {
    $('.log-panel.full [data-logfull]')?.click()
    shut()
    if (document.body.classList.contains('nav-open')) {
      document.body.classList.remove('nav-open')
      $('[data-nav]')?.focus()
    }
  }
  const panel = e.target.closest?.('dialog')
  if (panel && $('[data-search]', panel)) {
    if (e.key === 'Tab' && !$('small', panel).hidden) {
      e.preventDefault()
      panel.dataset.scope = panel.dataset.scope === 'page' ? 'global' : 'page'
      const field = $('[data-search]', panel)
      field.focus()
      search(field)
      return
    }
    const links = $$('.results a', panel)
    const at = links.indexOf(e.target)
    if (links.length && ['ArrowDown', 'ArrowUp'].includes(e.key)) {
      e.preventDefault()
      links[at < 0 && e.key === 'ArrowUp' ? links.length - 1 : (at + (e.key === 'ArrowDown' ? 1 : -1) + links.length) % links.length].focus()
    }
    if (e.key === 'Enter' && at < 0) links[0]?.click()
    return
  }
  if ((e.key === '/' || (e.ctrlKey || e.metaKey) && e.key === 'k') && !e.target.matches('input,textarea,[contenteditable]')) { e.preventDefault(); $('[data-opens=search]')?.click() }
  const list = e.target.closest?.('[role=listbox], [role=menu]') || e.target.matches?.('[aria-expanded=true]') && e.target.nextElementSibling
  if (!list) return
  const items = $$('[role=option], [role=menuitem]', list)
  const at = items.indexOf(document.activeElement)
  const go = { ArrowDown: at + 1, ArrowUp: at - 1, Home: 0, End: items.length - 1 }[e.key]
  if (go !== undefined && items.length) { e.preventDefault(); items[(go + items.length) % items.length].focus() }
  else if (e.target.matches('[role=option]') && (e.key === 'Enter' || e.key === ' ')) { e.preventDefault(); choose(e.target) }
  else if (e.key.length === 1) items.find(i => i.textContent.toLowerCase().startsWith(e.key.toLowerCase()))?.focus()
})

// ---- confirmation of actions that cannot be undone

let confirmed = 0 // until when the password counts; the server decides, this only skips the question
function checkedActions(checks) {
  return Object.fromEntries(checks.map(([n, i]) => [n, i.checked]))
}

async function showConfirm(button, c, resume) {
  if (c.Plan) {
    const plan = await send('GET', c.Plan)
    if (!plan.ok) return toast(plan.data.message || 'Could not load the restart plan.', true)
    c.Text = plan.data.message
  }
  const field = (label, type, value = '') => {
    const id = 'c' + Math.random().toString(36).slice(2)
    const input = el('input', { id, type, value })
    const node = el('div', { className: 'field' }, el('label', { htmlFor: id, textContent: label }), input)
    return [node, input]
  }
  const status = c.Password && (await send('GET', '/api/ui/confirmed')).data
  const needsPassword = c.Password && !status[c.Security ? 'security' : 'confirmed']
  const dialog = el('dialog')
  dialog.setAttribute('aria-labelledby', 'confirm-title')
  const close = el('button', { type: 'button', className: 'plain', onclick: () => dialog.close() }, icon('x'))
  close.setAttribute('aria-label', 'Close')
  const ok = el('button', { className: 'danger', textContent: needsPassword ? 'Continue' : c.Button || 'Confirm' })
  const step = el('form', {}, el('p', { textContent: c.Text }))
  if (c.Points?.length) step.append(el('ul', {}, ...c.Points.map(p => el('li', { textContent: p }))))
  const checks = (c.Checks || []).map(f => {
    const id = 'c' + f.Name, input = el('input', { id, type: 'checkbox', checked: !!f.Value })
    step.append(el('div', { className: 'field check' }, input, el('label', { htmlFor: id, textContent: f.Label })))
    return [f.Name, input]
  })
  let edit
  if (c.Edit) {
    const [node, input] = field(c.Edit, 'text', c.Initial || '')
    step.append(node)
    edit = input
  }
  let typed
  if (c.Label && !document.body.dataset.oneStep) {
    const [node, input] = field(c.Label, 'text')
    step.append(el('p', { textContent: `Type "${c.Value}" to confirm.` }), node)
    typed = input
    ok.disabled = true
    input.oninput = () => { ok.disabled = input.value !== c.Value }
  }
  step.append(el('div', { className: 'end' }, el('button', { type: 'button', textContent: 'Cancel', onclick: () => dialog.close() }), ok))
  dialog.append(el('header', {}, el('h2', { id: 'confirm-title', textContent: c.Title }), close), step)
  const run = async () => {
    if (resume) { dialog.close(); return resume(edit?.value) }
    if (await act(button, checkedActions(checks))) dialog.close()
  }
  step.onsubmit = async e => {
    e.preventDefault()
    e.stopPropagation()
    if (typed && typed.value !== c.Value) return
    if (!needsPassword) return run()
    const [node, input] = field('Your Password', 'password')
    input.autocomplete = 'current-password'
    const last = el('form', {}, node, el('div', { className: 'end' }, el('button', { className: 'danger', textContent: c.PasswordOK || 'Confirm' })))
    last.onsubmit = async e => {
      e.preventDefault()
      e.stopPropagation()
      const res = await send('POST', '/api/ui/confirm-password', { password: input.value })
      if (res.ok) run()
      else toast(explain(res.data), true)
    }
    if (status.passkey) last.append(el('button', { type: 'button', textContent: 'Confirm with passkey', onclick: async () => {
      const res = await send('POST', '/api/ui/passkeys/confirm', {})
      if (res.ok) run()
      else toast(explain(res.data), true)
    } }))
    step.replaceWith(last)
    input.focus()
  }
  dialog.onclose = () => { document.body.append($('#toasts')); dialog.remove() }
  document.body.append(dialog)
  dialog.showModal()
}

// ---- live pages

let waiting, due
function live() {
  const seconds = Number(document.body.dataset.refresh)
  if (seconds > 0) {
    const tick = async () => {
      try {
        if (!document.hidden) await refresh()
      } catch { /* Try again when the connection comes back. */ }
      setTimeout(tick, seconds * 1000)
    }
    setTimeout(tick, seconds * 1000)
  }
  if (!('live' in document.body.dataset)) return
  const events = new EventSource('/events')
  events.onmessage = e => {
    const detail = JSON.parse(e.data)
    document.dispatchEvent(new CustomEvent('live', { detail }))
    // The scan of a whole server sends an event for each image. Only the page of the resource shows its steps.
    const other = detail.type?.startsWith('image_scan_') && !location.pathname.includes(detail.uuid)
    if (other && detail.type === 'image_scan_progress') return
    const at = Date.now() + (other ? 10000 : 400)
    if (waiting && due <= at) return
    clearTimeout(waiting)
    due = at
    waiting = setTimeout(() => { waiting = undefined; refresh() }, at - Date.now())
  }
}

// Keep the searchable buffer separate from the small set of visible rows.
function logViewer(log, tools) {
  const rows = [], height = 22
  let bytes = 0
  const encoder = new TextEncoder()
  const search = $('input', tools)
  const detail = el('pre', { className: 'log-detail', hidden: true })
  log.after(detail)
  log.classList.add('runtime-log')
  const levels = ['debug', 'info', 'warn', 'error', 'other']
  const load = key => { try { return localStorage.getItem(key) } catch { return null } }
  const save = (key, val) => { try { localStorage.setItem(key, val) } catch {} }
  const level = el('select', { 'ariaLabel': 'Log level' }, el('option', { value: '', textContent: 'All levels' }))
  for (const key of levels) level.append(el('option', { value: key, textContent: key }))
  if (levels.includes(load('log-level'))) level.value = load('log-level')
  const view = el('button', { type: 'button' })
  const count = el('small')
  tools.append(level, view, count)
  let textView = load('log-text') !== 'false', following = $('[data-logstop]', tools).getAttribute?.('aria-pressed') !== 'false', filtered = [], frame, dirty = false
  const paint = () => {
    frame = 0
    const needle = search.value.toLowerCase()
    if (dirty) {
      if (rows.some(row => row.stamp)) rows.sort((a, b) => a.stamp.localeCompare(b.stamp) || a.source - b.source)
      let remove = 0
      while (rows.length - remove > 50000 || bytes > 5 * 1024 * 1024) bytes -= rows[remove++].size
      if (remove) rows.splice(0, remove)
      filtered = rows.filter(r => (!level.value || level.value === r.level) && (!needle || r.text.toLowerCase().includes(needle)))
      count.textContent = filtered.length + ' lines'
      dirty = false
    }
    const max = filtered.length
    const from = Math.max(0, Math.floor(log.scrollTop / height) - 6)
    const to = Math.min(max, from + Math.ceil(log.clientHeight / height) + 14)
    const pad = n => { const block = el('div'); block.style.height = n * height + 'px'; return block }
    const nodes = [pad(from)]
    for (const row of filtered.slice(from, to)) {
      const line = el('span', { className: 'log-line' + (row.err ? ' err' : '') })
      if (!textView) {
        line.append(el('b', { textContent: row.level.padEnd(7) }))
        line.onclick = () => { detail.textContent = row.text; detail.hidden = false }
      }
      const lower = row.text.toLowerCase()
      let start = 0, index
      while (needle && (index = lower.indexOf(needle, start)) !== -1) {
        line.append(row.text.slice(start, index), el('mark', { textContent: row.text.slice(index, index + needle.length) }))
        start = index + needle.length
      }
      line.append(row.text.slice(start) + '\n')
      nodes.push(line)
    }
    nodes.push(pad(max - to))
    log.replaceChildren(...nodes)
    view.replaceChildren(icon(textView ? 'list' : 'scroll-text'), textView ? 'Grid view' : 'Text view')
  }
  const schedule = () => { frame ||= requestAnimationFrame(paint) }
  log.onscroll = schedule
  const reset = () => { log.scrollTop = 0; dirty = true; detail.hidden = true; schedule() }
  search.placeholder = 'Search logs (Ctrl+F)'
  search.oninput = reset
  level.onchange = () => { save('log-level', level.value); reset() }
  view.onclick = () => { textView = !textView; save('log-text', textView); reset() }
  $('[data-logfull]', tools).onclick = e => {
    const full = tools.parentElement.classList.toggle('full')
    e.currentTarget.setAttribute('aria-pressed', full)
    e.currentTarget.lastChild.textContent = full ? 'Exit fullscreen' : 'Fullscreen'
    if (following) log.scrollTop = log.scrollHeight
  }
  $('[data-logstop]', tools).onclick = e => {
    following = !following
    e.currentTarget.setAttribute('aria-pressed', following)
    if (following) log.scrollTop = log.scrollHeight
  }
  const contents = () => rows.map(r => r.text).join('\n')
  $('[data-logcopy]', tools).onclick = async () => {
    try {
      await copyText(contents())
      toast('Log copied.')
    } catch { toast('Could not copy the log. Use Download to save it.', true) }
  }
  $('[data-logsave]', tools).onclick = () => {
    const link = el('a', { href: URL.createObjectURL(new Blob([contents()])), download: log.getAttribute('aria-label').replace(/\W+/g, '-') + '.txt' })
    link.click()
    URL.revokeObjectURL(link.href)
  }
  const url = new URL(log.dataset.source, location.href)
  const times = url.searchParams.has('times')
  if (url.pathname === '/logs' || url.pathname.startsWith('/deployment-log/')) {
    url.searchParams.set('download', '1')
    const save = $('[data-logsave]', tools)
    const menu = el('div', { className: 'menu' })
    save.replaceWith(menu)
    save.lastChild.textContent = 'Download visible logs'
    menu.append(el('button', { type: 'button', ariaExpanded: 'false' }, icon('download'), 'Download', icon('chevron-down')),
      el('div', { hidden: true }, save, el('a', { className: 'button', textContent: 'Download all logs', href: url.href, download: 'logs.txt' })))
  }
  const resize = new ResizeObserver(schedule)
  resize.observe(log)
  paint()
  return ({ text, err, origin, source = 0 }) => {
    const scroll = following && !search.value && log.scrollTop + log.clientHeight >= log.scrollHeight - 40
    for (let part of text.split('\n')) {
      const stamp = origin && part.match(/^\d{4}-\d\d-\d\dT\S+ /)?.[0] || ''
      if (origin) part = (times ? stamp : '') + '[' + origin + '] ' + part.slice(stamp.length)
      const key = part.match(/\b(debug|info|warn|error)\b/i)?.[1].toLowerCase() || (err ? 'error' : 'other')
      const size = encoder.encode(part).length + 1
      bytes += size
      rows.push({ text: part, stamp: stamp.replace(/(?:\.(\d+))?Z $/, (_, fraction = "") => "." + fraction.padEnd(9, "0")), source, err, level: key, size })
    }
    dirty = true
    schedule()
    if (scroll) requestAnimationFrame(() => { log.scrollTop = log.scrollHeight })
  }
}

function follow(log) {
  const source = new EventSource(log.dataset.source)
  const tools = log.previousElementSibling?.matches('.logtools') ? log.previousElementSibling : null
  const viewer = tools && logViewer(log, tools)
  log.scrollTop = log.scrollHeight
  source.onmessage = e => {
    const data = JSON.parse(e.data)
    if (viewer) return viewer(data)
    const atEnd = log.scrollTop + log.clientHeight > log.scrollHeight - 40
    for (const part of data.text.split('\n')) log.append(el('span', { textContent: part + '\n', className: data.err ? 'err' : '' }))
    while (log.childElementCount > 50000) log.firstChild.remove()
    if (atEnd) log.scrollTop = log.scrollHeight
  }
  source.addEventListener('complete', () => { source.close(); log.removeAttribute('data-source') })
  source.addEventListener('end', () => { source.close(); log.removeAttribute('data-source'); if (!viewer) refresh() })
}

// Natural Earth's outlines and the markers use the same equirectangular projection.
function trafficPoint(point) {
  const [lat, lon] = point.split(',').map(Number)
  if (Math.abs(lat) <= 90 && Math.abs(lon) <= 180) return [360 + lon * 2, 180 - lat * 2]
}

function trafficMap(svg, world, rows, input) {
  const shape = (tag, attrs, parent = svg) => {
    const node = document.createElementNS(svg.namespaceURI, tag)
    for (const [key, value] of Object.entries(attrs)) node.setAttribute(key, value)
    parent.append(node)
    return node
  }
  const land = {}
  for (const [code, [d]] of Object.entries(world)) land[code] = shape('path', { d })
  const details = svg.nextElementSibling
  for (const row of rows) {
    const cell = row.cells[0], code = $('[data-country]', cell)?.dataset.country
    const country = world[code]
    const city = svg.dataset.map === 'city'
    const point = city ? trafficPoint($('[title]', cell)?.title || '') : country?.slice(1)
    if (!point) continue
    const [x, y] = point
    const name = cell.textContent.trim(), requests = Number(row.cells[1].textContent)
    const label = name + ' · ' + requests.toLocaleString() + ' requests · ' + row.cells[2].textContent + ' bytes'
    const marker = shape('g', { role: 'button', tabindex: 0, 'aria-label': label })
    shape('circle', { cx: x, cy: y, r: Math.min(12, 5 + Math.log10(requests + 1)) }, marker)
    shape('title', {}, marker).textContent = label
    marker.onfocus = marker.onmouseenter = () => { details.textContent = label }
    marker.onclick = () => {
      input.value = input.value === name ? '' : name
      input.oninput()
      details.textContent = input.value ? label : 'All locations'
    }
    marker.onkeydown = e => {
      if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); marker.onclick() }
    }
    if (!city) {
      land[code].classList.add('active')
      land[code].onclick = marker.onclick
      land[code].onmouseenter = marker.onmouseenter
    }
  }
}

function trafficTables(root) {
  const get = k => { try { return localStorage.getItem('traffic-' + k) } catch {} }
  const set = (k, v) => { try { localStorage.setItem('traffic-' + k, v) } catch {} }
  for (const setup of $$('[data-traffic-setup]', root)) {
    const key = 'dismiss-' + setup.dataset.trafficSetup
    setup.hidden = get(key) === '1'
    $('button', setup).onclick = () => { setup.hidden = true; set(key, '1') }
  }
  for (const places of $$('[data-locations]', root)) {
    const tables = $$('[data-breakdown]', places)
    if (tables.length !== 2) continue
    const buttons = $$(':scope > button', places)
    const select = n => tables.forEach((table, i) => {
      table.hidden = i !== n
      buttons[i].setAttribute('aria-pressed', i === n)
    })
    buttons.forEach((button, n) => { button.onclick = () => { select(n); set('locations', n) } })
    select(get('locations') === '1' ? 1 : 0)
  }
  for (const section of $$('[data-breakdown]', root)) {
    const body = $('tbody', section), rows = [...body.rows], headers = $$('th', section)
    const tools = $('[data-tools]', section), more = $('[data-more]', section), input = $('input', section)
    const key = 'order-' + section.dataset.breakdown
    const label = tools?.textContent
    let showTools = false, all = false, order = Number(get(key)) || -2
    if (![1, 2, 3, -1, -2, -3].includes(order)) order = -2
    function show() {
      let count = 0
      for (const row of rows) {
        const match = (showTools || !('tool' in row.dataset)) && row.textContent.toLowerCase().includes(input.value.toLowerCase())
        row.hidden = !match || (++count > 10 && !all)
      }
      more.hidden = count <= 10
      more.textContent = all ? 'Show fewer' : 'Show all'
    }
    function sort() {
      const i = Math.abs(order) - 1
      rows.sort((a, b) => {
        const x = a.cells[i].textContent.trim(), y = b.cells[i].textContent.trim()
        return Math.sign(order) * (i ? Number(x) - Number(y) : x.localeCompare(y))
      })
      body.append(...rows)
      headers.forEach((th, n) => th.setAttribute('aria-sort', i === n ? (order > 0 ? 'ascending' : 'descending') : 'none'))
      show()
    }
    headers.forEach((th, n) => {
      $('button', th).onclick = () => {
        order = (n + 1) * (order === n + 1 ? -1 : 1)
        set(key, order)
        sort()
      }
    })
    if (tools) tools.onclick = () => { showTools = !showTools; tools.textContent = showTools ? 'Hide container tooling' : label; show() }
    more.onclick = () => { all = !all; show() }
    input.oninput = show
    sort()
    const svg = $('svg[data-map]', section)
    if (svg) fetch(svg.dataset.world).then(r => r.json()).then(world => {
      trafficMap(svg, world, rows, input)
    }).catch(() => svg.parentElement.hidden = true)
  }
}

// Render only the visible lines. User input stays in the textarea and text nodes.
function tokens(line) {
  const parts = []
  const re = /("(?:\\.|[^"\\])*"|'[^']*'|#.*$|^\s*;.*$|^\s*(?:-\s+)?[\w.-]+(?=\s*[:=])|\$\{?\w+\}?|\b(?:FROM|RUN|CMD|ENTRYPOINT|ARG|WORKDIR|COPY|ADD|ENV|LABEL|EXPOSE|VOLUME|USER|SHELL|HEALTHCHECK|if|then|else|fi|do|done|for|in|export|echo|set|true|false|null|\d+)\b)/gi
  let i = 0
  for (const m of line.matchAll(re)) {
    const word = m[0]
    const kind = /^\s*[#;]/.test(word) ? 'comment' : /^\s*[:=]/.test(line.slice(m.index + word.length)) ? 'key' : /^["']/.test(word) ? 'string' : 'keyword'
    parts.push(line.slice(i, m.index), el('span', { className: kind, textContent: word }))
    i = m.index + word.length
  }
  return [...parts, line.slice(i)]
}

function editor(area) {
  if (area.closest('.editor')) return
  const wrap = el('div', { className: 'editor' })
  const layer = el('div', { className: 'syntax', ariaHidden: 'true' })
  const numbers = el('div', { className: 'numbers', ariaHidden: 'true' })
  const search = el('input', { type: 'search', placeholder: 'Find in file', ariaLabel: 'Find in file' })
  const count = el('small')
  const action = (textContent, onclick) => el('button', { type: 'button', textContent, onclick })
  const close = () => { bar.hidden = true; area.focus() }
  const bar = el('div', { className: 'code-find', hidden: true }, search, count,
    action('Prev', () => find(-1)), action('Next', () => find(1)), action('×', close))
  const open = () => { bar.hidden = false; search.focus(); search.select() }
  const toggle = action('Find', open)
  area.before(wrap)
  wrap.append(toggle, bar, el('div', { className: 'code-view' }, numbers, layer, area))
  area.wrap = 'off'
  let lines, frame, hits, current
  function paint() {
    frame = 0
    const h = parseFloat(getComputedStyle(area).lineHeight)
    const start = Math.max(0, Math.floor(area.scrollTop / h) - 1)
    const visible = lines.slice(start, start + Math.ceil(area.clientHeight / h) + 2)
    layer.style.transform = 'translate(' + -area.scrollLeft + 'px,' + (start*h-area.scrollTop) + 'px)'
    numbers.style.transform = 'translateY(' + (start*h-area.scrollTop) + 'px)'
    layer.replaceChildren(...visible.map(line => el('div', {}, ...tokens(line), '\n')))
    numbers.textContent = visible.map((_, i) => start+i+1).join('\n')
  }
  const schedule = () => { if (!frame) frame = requestAnimationFrame(paint) }
  function reset() {
    lines = area.value.split('\n')
    hits = null
    count.textContent = ''
    schedule()
  }
  function find(step) {
    if (!search.value) return search.focus()
    if (!hits) {
      const pattern = new RegExp(RegExp.escape(search.value), 'gi')
      hits = Array.from(area.value.matchAll(pattern), match => match.index)
      current = step > 0 ? -1 : 0
    }
    if (!hits.length) { count.textContent = 'No match'; return }
    current = (current + step + hits.length) % hits.length
    count.textContent = (current + 1) + '/' + hits.length
    const i = hits[current], prefix = area.value.slice(0, i)
    area.setSelectionRange(i, i + search.value.length)
    area.focus({ preventScroll: true })
    requestAnimationFrame(() => {
      const before = prefix.split('\n')
      area.scrollTo({
        behavior: 'instant',
        top: (before.length - 1) * parseFloat(getComputedStyle(area).lineHeight) - area.clientHeight / 2,
        left: before.at(-1).replaceAll('\t', '  ').length * numbers.offsetWidth / 6 - area.clientWidth / 2
      })
    })
  }
  search.oninput = () => { hits = null; count.textContent = '' }
  wrap.onkeydown = e => {
    if ((e.metaKey || e.ctrlKey) && e.key === 'f') open()
    else if (e.key === 'Escape' && !bar.hidden) close()
    else if (e.key === 'Enter' && e.target === search) find(e.shiftKey ? -1 : 1)
    else return
    e.preventDefault()
    e.stopPropagation()
  }
  area.addEventListener('input', reset)
  area.onscroll = schedule
  new ResizeObserver(schedule).observe(area)
  reset()
  codeEditor(area)
}

function codeEditor(area) {
  if (area.disabled || area.readOnly) return
  area.title = 'Tab indents. Press Escape, then Tab to move focus.'
  function replace(text, from, to, mode) {
    area.setSelectionRange(from, to)
    if (!document.execCommand('insertText', false, text)) {
      area.setRangeText(text, from, to, mode)
      area.dispatchEvent(new Event('input', { bubbles: true }))
    } else if (mode === 'select') area.setSelectionRange(from, from + text.length)
  }
  let leave = false
  area.onkeydown = e => {
    if (e.key === 'Escape') { leave = true; return }
    if (leave || e.ctrlKey || e.metaKey || e.altKey || e.isComposing) { leave = false; return }
    const start = area.selectionStart, end = area.selectionEnd
    const line = area.value.slice(area.value.lastIndexOf('\n', start - 1) + 1, start)
    if (e.key === 'Enter') {
      const indent = line.match(/^[ \t]+/)?.[0]
      if (!indent) return
      replace('\n' + indent, start, end, 'end')
    } else if (e.key === 'Tab') {
      if (start === end && e.shiftKey && !line.startsWith(' ') && !line.startsWith('\t')) return
      if (start === end && !e.shiftKey) replace('  ', start, end, 'end')
      else {
        const from = start - line.length
        const lines = area.value.slice(from, end).replace(/^(?!$)/gm, '  ')
        const text = e.shiftKey ? area.value.slice(from, end).replace(/^(?: {1,2}|\t)/gm, '') : lines
        replace(text, from, end, 'select')
      }
    } else return
    e.preventDefault()
  }
}

function sharedVariables(select) {
  const field = document.getElementById(select.dataset.insert)
  const options = [...select.options].slice(1)
  const prefix = () => field.value.slice(0, field.selectionStart).match(/\{\{[\w.]*$/)?.[0] || ''
  field.oninput = () => {
    const typed = prefix().toLowerCase()
    for (const option of options) option.hidden = !option.value.toLowerCase().startsWith(typed)
    const matches = options.filter(o => !o.hidden)
    select.options[0].textContent = typed && matches.length === 1 ? 'Tab: ' + matches[0].value : 'Insert shared variable…'
  }
  function insert(value) {
    if (!value || field.disabled || field.readOnly) return
    const end = field.selectionEnd
    field.setRangeText(value, field.selectionStart - prefix().length, end + (field.value.startsWith('}}', end) ? 2 : 0), 'end')
    select.value = ''
    field.focus()
    field.dispatchEvent(new Event('input', { bubbles: true }))
  }
  select.onchange = () => insert(select.value)
  field.onkeydown = e => {
    if (e.key !== 'Tab' || e.shiftKey || !prefix()) return
    const matches = options.filter(o => !o.hidden)
    if (matches.length === 1) { e.preventDefault(); insert(matches[0].value) }
  }
}

function start(root = document) {
  if ($('[data-load-traffic]', root)) refresh(true)
  if ($('[data-load-files]', root)) {
    history.replaceState(history.state, '', '?load=1')
    refresh(true)
  }
  for (const tab of $$('.tabs [aria-current], .side [aria-current]', root)) {
    const nav = tab.parentElement
    if (nav.scrollWidth > nav.clientWidth) nav.scrollLeft += tab.getBoundingClientRect().left - nav.getBoundingClientRect().left - (nav.clientWidth - tab.offsetWidth) / 2
  }
  $$('[data-insert]', root).forEach(sharedVariables)
  $$('[data-browse]', root).forEach(button => button.onclick = async () => {
    const res = await send('GET', button.dataset.browse)
    if (!res.ok) return toast(res.data.message, true)
    const field = document.getElementById(button.dataset.field)
    const select = el('select', { ariaLabel: 'Secret manager keys' })
    select.add(new Option(res.data.keys.length ? 'Choose a key…' : 'No keys found', ''))
    for (const key of res.data.keys) select.add(new Option(key, key))
    select.onchange = () => { field.value = select.value; select.remove(); field.focus() }
    button.parentNode.querySelector('select')?.remove()
    button.after(select)
    select.focus()
  })
  $$('textarea.code', root).forEach(editor)
  trafficTables(root)
  $$('[data-poll]', root).forEach(el => {
    const timer = setInterval(() => {
      if (!el.isConnected) clearInterval(timer)
      else if (!document.hidden) refresh()
    }, Number(el.dataset.poll) * 1000)
  })
  $$('[data-scan]', root).forEach(smartScan)
  $$('[data-abilities]', root).forEach(summary)
  $$('.listbox.many', root).forEach(chips)
  $$('form[data-action]', root).forEach(f => { initial.set(f, values(f)); conditions(f); repositoryPaths(f); fileMountPath(f) })
  $$('time', root).forEach(t => {
    const date = new Date(t.dateTime), full = date.toLocaleString([], { dateStyle: 'medium', timeStyle: 'short' })
    t.textContent = 'ago' in t.dataset ? since(date) : full
    if ('ago' in t.dataset) t.title = full
  })
  $$('[data-source]', root).forEach(follow)
  $$('[data-canvas]', root).forEach(graph)
}
document.addEventListener('DOMContentLoaded', () => {
  start()
  live()
  $$('form[data-load-form]').forEach(f => submit(f, false, true))
  const task = new URLSearchParams(location.search).get('task_uuid')
  if (task) document.querySelector('[data-opens="task-' + CSS.escape(task) + '"]')?.click()
})


// A job reports its steps while the dialog is open.
async function progress(url) {
  const dialog = el('dialog')
  const close = el('button', { type: 'button', className: 'plain', onclick: () => dialog.close() }, icon('x'))
  close.setAttribute('aria-label', 'Close')
  const title = el('h2', { id: 'progress-title' }), list = el('ol'), note = el('p')
  dialog.setAttribute('aria-labelledby', title.id)
  dialog.append(el('header', {}, title, close), list, note)
  dialog.onclose = () => { document.body.append($('#toasts')); dialog.remove(); refresh(true) }
  document.body.append(dialog)
  dialog.showModal()
  while (dialog.open) {
    const { ok, data } = await send('GET', url)
    note.textContent = data.message || ''
    if (!ok) break
    title.textContent = data.title
    list.setAttribute('aria-label', data.label)
    list.replaceChildren(...data.steps.map((step, i) => {
      const state = data.states[i]
      const [kind, name] = ({ Done: ['ok', 'circle-check'], Failed: ['bad', 'circle-x'], Waiting: ['', 'clock'] })[state] || ['busy', 'loader-circle']
      const sign = el('span', { className: 'badge ' + kind }, icon(name))
      sign.setAttribute('role', 'img')
      sign.setAttribute('aria-label', state)
      return el('li', {}, sign, ' ' + step)
    }))
    if (data.finished) break
    await new Promise(resolve => setTimeout(resolve, 700))
  }
}

// The same graph shows project and server groups, resource links and assignments.
async function graph(root) {
  const view = $('.graph', root), world = $('.graph-world', root)
  const tools = $('.graph-tools', root), links = $('.graph-links', root)
  const call = async (method, path = '', body, base = root.dataset.canvas) => {
    const reply = await send(method, base + path + '?team=' + root.dataset.team, body)
    if (!reply.ok) toast(explain(reply.data), true)
    return reply.ok ? reply.data : null
  }
  const data = await call('GET')
  if (!data || !root.isConnected) return
  if (data.containers_endpoint) {
    const extra = await call('GET', '/containers')
    if (extra) data.nodes.push(...extra.nodes)
  }
  const button = (textContent, onclick) => el('button', { type: 'button', textContent, onclick })
  const items = new Map(), lines = []
  const svg = name => document.createElementNS('http://www.w3.org/2000/svg', name)
  const edges = svg('svg')
  world.replaceChildren(edges)
  let x = 24, y = 24, scale = 1, drag, selected, linking = false
  function paint() {
    world.style.transform = 'translate(' + x + 'px,' + y + 'px) scale(' + scale + ')'
  }
  function zoom(factor, atX = view.clientWidth / 2, atY = view.clientHeight / 2) {
    const next = Math.max(.15, Math.min(3, scale * factor))
    x = atX - (atX - x) * next / scale
    y = atY - (atY - y) * next / scale
    scale = next
    paint()
  }
  function fit() {
    if (!items.size) return
    const values = [...items.values()]
    const left = Math.min(...values.map(v => v.x)), top = Math.min(...values.map(v => v.y))
    const width = Math.max(...values.map(v => v.x)) - left + 256
    const height = Math.max(...values.map(v => v.y)) - top + 80
    scale = Math.max(.15, Math.min(1, (view.clientWidth - 48) / width, (view.clientHeight - 48) / height))
    x = (view.clientWidth - width * scale) / 2 - left * scale
    y = 24 - top * scale
    paint()
  }
  function draw() {
    for (const v of items.values()) v.box.style.transform = 'translate(' + v.x + 'px,' + v.y + 'px)'
    for (const [line, from, to] of lines) {
      const sx = from.x + 108, sy = from.y + 40, tx = to.x + 108, ty = to.y + 40
      line.setAttribute('d', 'M' + sx + ',' + sy + ' C' + (sx + 120) + ',' + sy + ' ' + (tx - 120) + ',' + ty + ' ' + tx + ',' + ty)
    }
  }
  function together(v, item) {
    return item === v || item.parent === v || (v.bundle && item.bundle === v.bundle && item.parent === v.parent)
  }
  function move(v, dx, dy) {
    if (!v) { x += dx; y += dy; paint(); return }
    for (const item of items.values()) {
      if (together(v, item)) { item.x += dx / scale; item.y += dy / scale }
    }
    draw()
  }
  async function save(v) {
    if (!v?.movable) return
    const positions = {}
    const base = v.bundle ? '/canvas/api/projects/' + v.project.uuid + '/environments/' + v.bundle + '/canvas' : root.dataset.canvas
    for (const item of items.values()) {
      if (item !== v && !(v.bundle && together(v, item))) continue
      const x = item.x - (v.bundle ? v.parent.x + 20 : 0)
      const y = item.y - (v.bundle ? v.parent.y + 70 : 0)
      positions[item.id] = { x: Math.round(x), y: Math.round(y) }
    }
    const dx = v.x - v.savedX, dy = v.y - v.savedY
    for (const item of items.values()) {
      if (together(v, item)) { item.savedX = item.x; item.savedY = item.y }
    }
    if (!await call('PATCH', '/positions', { positions }, base)) {
      for (const item of items.values()) {
        if (!together(v, item)) continue
        item.x -= dx; item.y -= dy
        item.savedX -= dx; item.savedY -= dy
      }
      draw()
    }
  }
  function add(row, group, parent, pos) {
    const box = el('div', { className: 'graph-node', tabIndex: 0 })
    const bundle = parent && row.type !== 'empty' && data.can_move_groups && row.environment?.uuid
    const movable = data.can_edit && (group ? data.can_move_zones : !!data.environment || !!bundle)
    const v = { ...row, box, parent, group, movable, bundle, ...pos, savedX: pos.x, savedY: pos.y }
    items.set(row.id, v)
    box.classList.toggle('group', group)
    box.classList.toggle('movable', !!movable)
    const name = row.name || row.id
    const href = row.link?.replace(/^\/project\/([^/]+)\/([^/]+)\//, '/project/$1/environment/$2/')
    box.append(href?.startsWith('/') ? el('a', { href, textContent: name }) : el('strong', { textContent: name }))
    box.prepend(icon(group ? 'server' : /database|postgres|mysql|maria|mongo|redis|keydb|dragonfly|clickhouse/.test(row.type) ? 'database' : /service/.test(row.type) ? 'layers' : 'app-window'))
    if (!group) box.append(el('small', { textContent: [row.context, row.subtitle || row.type, row.status?.split(':')[0]].filter(Boolean).join(' · ') }))
    if (row.deployment) box.append(el('span', { className: 'badge', textContent: row.deployment.status }))
    if (row.security) box.append(el('span', { className: 'badge' + (row.security.status === 'update_now' ? ' bad' : ''), textContent: row.security.text, title: row.security.tooltip || '', ariaLabel: row.security.label }))
    box.title = [name, row.status, ...(row.children || []).map(c => c.name + ' ' + c.status)].filter(Boolean).join('\n')
    if (row.details) {
      const d = row.details
      const facts = [d.os, d.arch, d.cpus && d.cpus + ' CPUs', d.memory_bytes && Math.round(d.memory_bytes / 1073741824) + ' GiB', d.uptime_since, d.proxy?.type, d.proxy?.status].filter(Boolean).join(' · ')
      box.title += '\n' + facts
      const info = el('small', { textContent: facts })
      box.append(info)
      if (d.usage_endpoint) send('GET', '/canvas/api' + d.usage_endpoint + '?team=' + root.dataset.team).then(reply => {
        if (!reply.ok) return
        const samples = Object.entries(reply.data).filter(([, value]) => value != null).map(([key, value]) => key + ' ' + value + '%')
        if (samples.length) info.textContent = samples.join(' · ')
      })
    }
    box.onpointerdown = e => {
      if (e.target.closest('a') && !linking) return
      e.stopPropagation()
      if (linking) { e.preventDefault(); pick(v); return }
      box.focus({ preventScroll: true })
      begin(e, movable ? v : null)
    }
    box.onkeydown = e => {
      if (linking && e.key === 'Enter') { e.preventDefault(); pick(v) }
    }
    world.append(box)
    return v
  }
  if (!data.environment) data.zones.forEach((row, i) => add(row, true, null, row.position || { x: i * 300, y: 0 }))
  for (const row of data.nodes) {
    const parent = items.get(row.zone)
    if (parent && row.saved) parent.next = Math.max(parent.next || 0, row.saved.y + 100)
  }
  data.nodes.forEach((row, i) => {
    const parent = items.get(row.zone)
    const pos = parent ? { x: parent.x + 20 + (row.saved?.x || 0), y: parent.y + 70 + (row.saved?.y ?? parent.next ?? 0) } : { x: i % 3 * 300, y: Math.floor(i / 3) * 140 }
    if (parent && !row.saved) parent.next = (parent.next || 0) + 100
    add(row, false, parent, data.positions[row.id] || pos)
  })
  tools.replaceChildren(button('−', () => zoom(.8)), button('+', () => zoom(1.25)), button('Fit', fit))
  const hint = el('span', { className: 'muted' })
  function chooseSource(on) {
    selected?.box.classList.remove('selected')
    selected = null
    linking = on
    hint.textContent = on ? 'Choose the source, then the target. Escape cancels.' : items.size ? 'Drag to pan. Use arrow keys to move.' : 'No resources here yet.'
  }
  async function pick(v) {
    if (v.group || v.missing) return
    if (!selected) {
      if (data.layout === 'connect' && v.zone !== 'sources') return
      selected = v
      v.box.classList.add('selected')
      hint.textContent = 'Choose a target for ' + v.name
      return
    }
    const source = selected.id
    chooseSource(false)
    if (source !== v.id && await call('POST', '/links', { source, target: v.id })) graph(root)
  }
  if (data.can_edit && (data.environment || data.layout === 'connect')) tools.append(button('Connect', () => chooseSource(!linking)))
  tools.append(hint)
  chooseSource(false)
  links.replaceChildren()
  for (const edge of data.links) {
    const from = items.get(edge.source), to = items.get(edge.target)
    if (!from || !to) continue
    const line = svg('path')
    edges.append(line)
    lines.push([line, from, to])
    const label = from.name + ' → ' + to.name
    const url = '/links/' + encodeURIComponent(edge.id)
    links.append(el('span', { textContent: label + (edge.label ? ' · ' + edge.label : '') }))
    if (!data.can_edit || (!data.environment && data.layout !== 'connect') || edge.removable === false) continue
    if (data.environment) links.append(button('Rename', () => {
      showConfirm(null, { Title: 'Rename connection', Text: label, Edit: 'Connection label', Initial: edge.label, Button: 'Save' }, async value => {
        if (await call('PATCH', url, { label: value })) graph(root)
      })
    }))
    links.append(button('Disconnect', () => {
      showConfirm(null, { Title: 'Disconnect', Text: 'Disconnect ' + label + '?', Button: 'Disconnect' }, async () => {
        if (await call('DELETE', url)) graph(root)
      })
    }))
  }
  const fingers = new Map() // the pointers that are down: two of them zoom
  const spread = () => { const [a, b] = [...fingers.values()]; return Math.hypot(a.x - b.x, a.y - b.y) || 1 }
  function drop() { if (drag?.moved) save(drag.item); drag = null }
  function begin(e, item) {
    if (e.button !== 0) return
    fingers.set(e.pointerId, { x: e.clientX, y: e.clientY })
    if (fingers.size > 1) {
      drop()
      return
    }
    drag = { item, x: e.clientX, y: e.clientY }
    view.setPointerCapture(e.pointerId)
  }
  view.onpointerdown = e => { if (!e.target.closest('a')) begin(e, null) }
  view.onpointermove = e => {
    if (fingers.size === 2 && fingers.has(e.pointerId)) {
      const before = spread()
      fingers.set(e.pointerId, { x: e.clientX, y: e.clientY })
      const [a, b] = [...fingers.values()], rect = view.getBoundingClientRect()
      zoom(spread() / before, (a.x + b.x) / 2 - rect.left, (a.y + b.y) / 2 - rect.top)
      return
    }
    if (!drag) return
    move(drag.item, e.clientX - drag.x, e.clientY - drag.y)
    drag.x = e.clientX; drag.y = e.clientY; drag.moved = true
  }
  view.onpointerup = view.onpointercancel = e => fingers.delete(e.pointerId)
  view.onlostpointercapture = e => { fingers.delete(e.pointerId); drop() }
  view.onwheel = e => {
    e.preventDefault()
    const rect = view.getBoundingClientRect()
    zoom(e.deltaY < 0 ? 1.1 : 1 / 1.1, e.clientX - rect.left, e.clientY - rect.top)
  }
  view.onkeydown = e => {
    const v = [...items.values()].find(item => item.box === e.target && item.movable)
    const step = { ArrowLeft: [-20, 0], ArrowRight: [20, 0], ArrowUp: [0, -20], ArrowDown: [0, 20] }[e.key]
    if (step) { move(v, ...step); save(v) }
    else if (e.key === 'Escape') chooseSource(false)
    else if (e.key === '+' || e.key === '-') zoom(e.key === '+' ? 1.25 : .8)
    else if (e.key === '0') fit()
    else return
    e.preventDefault()
  }
  draw()
  fit()
}

document.addEventListener('load', e => {
  if (e.target.matches?.('.resource-logo img')) e.target.style.opacity = 1
}, true)
