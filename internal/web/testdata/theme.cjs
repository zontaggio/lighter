const assert = require('node:assert/strict')
const js = require('node:fs').readFileSync('assets/app.js', 'utf8')
const code = js.slice(js.indexOf('function savedPalette('), js.indexOf('// ---- messages'))
let reloads = 0
const jar = {}
const document = {
  get cookie() { return Object.entries(jar).map(p => p.join('=')).join('; ') },
  set cookie(value) { const [k, v] = value.split(';')[0].split('='); jar[k] = v }
}
const load = themeColor => require('node:vm').runInNewContext(code, {
  document, localStorage: { theme: 'custom', themeColor, customMode: 'light' }, location: { reload() { reloads++ } }
})
load('invalid')
assert.equal(reloads, 0)
load('#16a34a')
assert.deepEqual(Object.values(jar), ['#e7efeb', '#daf0e2', '#16a34a', '#f3f7f5', 'custom'])
load('#ffffff')
assert.equal(reloads, 1)
