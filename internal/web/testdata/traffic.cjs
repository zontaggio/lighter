const assert = require('node:assert/strict')
const js = require('node:fs').readFileSync('assets/app.js', 'utf8')
const saved = new Map()
const el = (dataset = {}) => ({ dataset, value: '', textContent: '', setAttribute(k, v) { this[k] = v } })
const headers = [el(), el(), el()]
for (const th of headers) th.button = el()
const rows = Array.from({ length: 12 }, (_, n) => ({
  ...el(), cells: ['path' + (n+1), String(n+1), String(12-n)].map(textContent => ({ textContent }))
}))
const body = { rows, append(...items) { this.rows = items } }
const section = { ...el({ breakdown: 'paths' }), tbody: body, th: headers, input: el(), '[data-more]': el(), '[data-tools]': el() }
const cities = el(), countries = el(), tabs = [el(), el()]
const root = {
  '[data-locations]': [{ '[data-breakdown]': [countries, cities], ':scope > button': tabs }],
  '[data-breakdown]': [section],
  '[data-country]': [el({ country: 'DE' })],
  '[data-traffic-setup]': [{ ...el({ trafficSetup: 'test' }), button: el() }]
}
const run = require('node:vm').runInNewContext(js.slice(js.indexOf('function trafficPoint('), js.indexOf('function start(root')) + 'Object.assign(trafficTables, { trafficPoint })', {
  $$: (key, parent) => parent[key], $: (key, parent) => parent[key],
  localStorage: { getItem: k => saved.get(k), setItem: (k, v) => saved.set(k, String(v)) }
})
run(root)
const visible = () => body.rows.filter(row => !row.hidden).map(row => row.cells[0].textContent)
assert.equal(visible().length, 10)
assert.equal(visible()[0], 'path12')
headers[1].button.onclick()
assert.equal(visible()[0], 'path1')
assert.equal(root['[data-country]'][0].textContent, 'Germany')
assert.equal(cities.hidden, true)
tabs[1].onclick()
root['[data-traffic-setup]'][0].button.onclick()
run(root)
assert.equal(root['[data-traffic-setup]'][0].hidden, true)
assert.equal(countries.hidden, true)
assert.equal(visible()[0], 'path1')
body.rows[0].dataset.tool = ''
section.input.oninput()
assert.equal(visible()[0], 'path2')
section['[data-tools]'].onclick()
assert.equal(visible()[0], 'path1')
section['[data-more]'].onclick()
assert.equal(visible().length, 12)

assert.deepEqual([...run.trafficPoint('52.52, 13.405')], [386.81, 74.96])
assert.equal(run.trafficPoint(''), undefined)
assert.equal(run.trafficPoint('100, 6'), undefined)
