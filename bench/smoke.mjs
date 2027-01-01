// Uses an instance like a person: makes an application, a database, and a service on its server, starts them, opens
// their logs, terminal, files, and details in a browser, and deletes them. The unit tests answer for Docker; this does not.
//   cd upstream/e2e && node ../../bench/smoke.mjs http://127.0.0.1:18100   # login from bench/baseline/.env
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { createRequire } from 'node:module'

const { chromium } = createRequire(process.cwd() + '/')('playwright')
const env = Object.fromEntries(readFileSync(new URL('baseline/.env', import.meta.url), 'utf8').split('\n').filter(l => l.includes('=')).map(l => [l.slice(0, l.indexOf('=')), l.slice(l.indexOf('=') + 1).replace(/^"|"$/g, '')]))
const browser = await chromium.launch()
const page = await browser.newPage({ baseURL: process.argv[2] })
const errors = []
page.on('pageerror', e => errors.push(e.message))
page.on('console', m => m.type() === 'error' && errors.push(m.text()))

await page.goto('/login')
await page.fill('[name=email]', env.ROOT_USER_EMAIL)
await page.fill('[name=password]', env.ROOT_USER_PASSWORD)
await page.click('form .primary')
await page.waitForURL(url => url.pathname !== '/login')

const api = async (method, path, body) => {
  const res = await page.evaluate(async ([method, path, body]) => {
    const res = await fetch(path.startsWith('/ui') ? '/api' + path : '/api/v1' + path, { method, body: body && JSON.stringify(body), headers: { 'X-Requested-With': 'Lighter', 'Content-Type': 'application/json', Accept: 'application/json' } })
    return { ok: res.ok, status: res.status, data: await res.json().catch(() => null) }
  }, [method, path, body])
  assert(res.ok, `${method} ${path}: ${res.status} ${JSON.stringify(res.data)}`)
  return res.data
}
const until = async (what, check, seconds = 180) => {
  for (const end = Date.now() + seconds * 1000; ; await new Promise(r => setTimeout(r, 1000))) {
    const value = await check()
    if (value) return value
    assert(Date.now() < end, 'waited too long for ' + what)
  }
}

await api('POST', '/ui/onboarding/skip') // a new instance opens the setup on every page
await api('POST', '/ui/confirm-password', { password: env.ROOT_USER_PASSWORD }) // for the deletes
const project = await api('POST', '/projects', { name: 'Smoke' })
const environment = (await api('GET', '/projects/' + project.uuid)).environments[0]
const server = (await api('GET', '/servers')).find(s => s.is_reachable !== false)
const place = { project_uuid: project.uuid, environment_name: environment.name, server_uuid: server.uuid, instant_deploy: true }
const compose = 'services:\n  web:\n    image: nginx:alpine\n    volumes: ["data:/data"]\nvolumes: {data: {}}\n'
const made = [
  ['application', 'applications', await api('POST', '/applications/dockerimage', { ...place, name: 'smoke-app', docker_registry_image_name: 'nginx', docker_registry_image_tag: 'alpine', ports_exposes: '80' })],
  ['database', 'databases', await api('POST', '/databases/postgresql', { ...place, name: 'smoke-db' })],
  ['service', 'services', await api('POST', '/services', { ...place, name: 'smoke-service', docker_compose_raw: Buffer.from(compose).toString('base64') })],
]
try {
  for (const [kind, path, { uuid }] of made) {
    await until(kind + ' to run', async () => (await api('GET', `/${path}/${uuid}`)).status.startsWith('running'))
    const base = `/project/${project.uuid}/environment/${environment.uuid}/${kind}/${uuid}`

    await page.goto(base + '/logs')
    await until(kind + ' log', async () => /nginx|database system is ready/.test(await page.locator('.log').first().innerText()), 20)

    await page.goto(base + '/terminal')
    const screen = page.locator('.xterm-rows')
    await until(kind + ' shell', async () => /[#$] *\S*$/.test((await screen.innerText()).trim()), 30)
    await page.locator('.xterm-helper-textarea').focus()
    await page.keyboard.type('echo smoke-$((40+2))\n')
    await until(kind + ' answer', async () => (await screen.innerText()).includes('smoke-42'), 20)

    await page.goto(base + '/files')
    await until(kind + ' files', async () => /\betc\b|\bdata\b|No volumes/i.test(await page.locator('main').innerText()), 20)

    await page.goto(base + '/details')
    assert.match(await page.locator('main').innerText(), new RegExp(uuid))
    console.log(kind, 'ok')
  }

  await page.goto(`/project/${project.uuid}/environment/${environment.uuid}/canvas`)
  await page.locator('.graph-world [style*=translate]').first().waitFor()
  const zoomed = await page.evaluate(() => {
    const view = document.querySelector('.graph'), world = document.querySelector('.graph-world'), r = view.getBoundingClientRect()
    const scale = () => Number(world.style.transform.match(/scale\((.+)\)/)[1])
    // Synthetic pointers cannot be captured.
    view.setPointerCapture = () => {}
    const fire = (type, id, x) => view.dispatchEvent(new PointerEvent(type, { pointerId: id, pointerType: 'touch', clientX: r.left + r.width / 2 + x, clientY: r.top + 100, button: 0, bubbles: true }))
    const before = scale()
    for (const [type, spread] of [['pointerdown', 50], ['pointermove', 100], ['pointerup', 100]]) for (const [id, side] of [[1, -1], [2, 1]]) fire(type, id, side * spread)
    return scale() / before
  })
  assert(Math.abs(zoomed - 2) < .01, 'two fingers zoomed by ' + zoomed)
  console.log('canvas ok')
} catch (e) {
  await page.screenshot({ path: process.env.SHOT || '/dev/null', type: 'png' }).catch(() => {})
  console.error(page.url())
  throw e
} finally {
  for (const [, path, { uuid }] of made) await api('DELETE', `/${path}/${uuid}`)
  await until('the project to be empty', async () => {
    const { applications, postgresqls, services } = await api('GET', `/projects/${project.uuid}/${environment.uuid}`)
    return ![applications, postgresqls, services].some(list => list?.length)
  })
  await api('DELETE', '/projects/' + project.uuid)
  await browser.close()
}
assert.deepEqual(errors, [])
