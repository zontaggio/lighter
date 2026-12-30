// A terminal: the output comes as server-sent events, and the input goes back in requests, one after the other.
for (const box of $$('[data-terminal]')) {
  const field = $('input[name=target]', box), message = $('.state', box), modes = $('.modes', box)
  const style = getComputedStyle(document.documentElement)
  const term = new Terminal({ cursorBlink: true, fontFamily: 'ui-monospace, "SF Mono", Menlo, Consolas, monospace', fontSize: 14, scrollback: 10000, theme: { background: style.getPropertyValue('--console-bg').trim(), foreground: style.getPropertyValue('--console-fg').trim(), cursor: '#ff7a4d' } })
  const fit = new FitAddon.FitAddon()
  let generation = 0
  let open // { id, source }

  const say = (text, bad) => { message.textContent = text; message.className = 'state' + (bad ? ' bad' : ''); message.setAttribute('role', bad ? 'alert' : 'status') }

  term.loadAddon(fit)
  term.open($('.screen', box))
  fit.fit()
  new ResizeObserver(() => fit.fit()).observe($('.screen', box))

  function close() {
    generation++
    if (!open) return
    open.source.close()
    send('DELETE', '/api/ui/terminal/' + open.id)
    open = undefined
  }

  async function connect(mode) {
    close()
    const attempt = generation
    const [server, container] = field.value.split(':')
    if (!server) return
    term.reset()
    say('Connecting…')
    modes.hidden = true
    const res = await send('POST', '/api/ui/terminal', { server, container, mode, columns: term.cols, rows: term.rows })
    if (generation !== attempt) {
      if (res.ok) send('DELETE', '/api/ui/terminal/' + res.data.id)
      return
    }
    if (!res.ok) return say(res.data.message || 'Could not start the terminal session.', true)
    const now = open = { id: res.data.id, source: new EventSource('/terminal/' + res.data.id) }
    now.source.onopen = () => { if (open === now) say('Connected') }
    modes.hidden = !res.data.can_attach
    for (const b of $$('button', modes)) b.setAttribute('aria-pressed', b.value === res.data.mode)
    now.source.onmessage = e => term.write(Uint8Array.from(atob(JSON.parse(e.data)), c => c.charCodeAt(0)))
    now.source.addEventListener('end', e => {
      now.source.close()
      if (open !== now) return
      open = undefined
      const { notice } = JSON.parse(e.data)
      say('Terminal session ended' + (notice ? ': ' + notice : '.'), !!notice)
    })
    now.source.onerror = () => {
      if (open !== now) return
      close()
      say('The connection was lost.', true)
    }
    term.focus()
  }

  let waiting = '', sending
  term.onData(async data => {
    waiting += data
    if (sending) return
    sending = true
    while (waiting && open) {
      const value = waiting
      waiting = ''
      await send('POST', `/api/ui/terminal/${open.id}/input`, { value })
    }
    waiting = ''
    sending = false
  })
  term.onResize(({ cols, rows }) => open && send('POST', `/api/ui/terminal/${open.id}/size`, { columns: cols, rows }))

  field.addEventListener('change', () => connect())
  modes.onclick = e => e.target.value && connect(e.target.value)
  $('[data-again]', box).onclick = () => connect()
  $('[data-full]', box).onclick = () => box.requestFullscreen()
  addEventListener('pagehide', close)

  if ('containers' in box.dataset) send('GET', '/api/ui/terminal/targets').then(({ data }) => {
    for (const t of data.targets || []) {
      const option = el('li', { textContent: t.label, tabIndex: -1 })
      option.setAttribute('role', 'option')
      option.dataset.value = t.value
      $('ul', box).append(option)
    }
  })
  if (field.value) connect()
  else say('Choose a server or a container to start a session.')
}
