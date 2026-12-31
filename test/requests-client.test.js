import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import test from 'node:test'
import { runInNewContext } from 'node:vm'

const client = await readFile(new URL('../client.js', import.meta.url), 'utf8')
function between(start, end) {
  const from = client.indexOf(start), to = client.indexOf(end, from)
  assert.ok(from >= 0 && to > from)
  return client.slice(from, to)
}

test('两个独立入口共用按钮、选择框和进度控件，不依赖另一入口挂载', () => {
  for (const tag of ['button', 'select', 'progress']) {
    assert.equal(client.split(`h('${tag}',`).length - 1, 1, tag)
  }
  assert.match(client, /const styles = controlStyles \+/)
  assert.match(client, /const automationStyles = controlStyles \+/)
  assert.match(client, /selectField\(t\('chooseKey'\), draft.key \|\| status.defaultKey, busy/)
  assert.match(client, /type: 'button', onClick, disabled/)
  assert.match(client, /busy \|\| moved, \{ type: 'submit' \}/)
})

test('指纹核对和自动授权保留显式选择，切换选择不会提交或默认授权第一份档案', () => {
  const pair = between('function Pair(', 'function accessState(')
  assert.match(pair, /checkbox\(t\('checked'\), checked, setChecked, busy\)/)
  assert.match(pair, /act\('trust', \{ fingerprint \}\).*busy \|\| !checked/)
  const selector = between("selectField(t('autoProfile')", "note(t('autoEmpty'))")
  assert.match(selector, /saved.selected \|\| choice, busy \|\| active/)
  assert.match(selector, /\['', t\('autoChoose'\)\]/)
  assert.doesNotMatch(selector, /sync\(|profiles\[0\]/)
  assert.match(client, /button\(t\('autoEnable'\).*if \(profile\) void sync\(profile\).*fv-grant.*busy \|\| !profile/)
})

// Run only the independent RPC loop, with a deterministic clock and deferred
// transport. No plugin factory, UI component, browser or real connection runs.
function watcher(t, after = '') {
  let now = 10000
  const timers = new Map(), calls = [], seen = []
  const watch = runInNewContext(`(${between('function watchRequests(', 'function createDock(')})`, {
    channel: '/fusion-vm', AbortController, Date: { now: () => now },
    setTimeout(fn, delay) { timers.set(fn, delay); return fn },
    clearTimeout(fn) { timers.delete(fn) },
  }, { timeout: 500 })
  const rpc = { call(channel, method, data, signal) {
    const { promise, resolve, reject } = Promise.withResolvers()
    calls.push({ channel, method, data: { ...data }, signal, resolve, reject })
    return promise
  } }
  const stop = watch({ rpc }, 'here', after, next => seen.push(next))
  t.after(stop)
  return {
    stop, calls, timers, seen,
    async send(response, elapsed = 0) {
      now += elapsed
      const pending = calls.at(-1)
      if (response instanceof Error) pending.reject(response)
      else pending.resolve(response)
      await new Promise(resolve => setImmediate(resolve))
    },
    tick(delay) {
      assert.equal(timers.size, 1)
      const [[fn, scheduled]] = timers
      assert.equal(scheduled, delay)
      now += delay; timers.delete(fn); fn()
    },
  }
}

const reply = request => ({ ok: true, value: { request } })
const prompt = { id: 'one', mode: 'read', reason: '', expiresAt: 190000 }

test('长等待仅传会话和游标，心跳不重复唤起；新请求替换、清空均只通知一次', async t => {
  const { calls, seen, send, tick } = watcher(t)
  assert.equal(calls.length, 1)
  assert.deepEqual(calls[0].data, { sessionId: 'here', after: '' })
  await send(reply(prompt)); tick(0)
  assert.deepEqual(calls[1].data, { sessionId: 'here', after: 'one' })
  await send(reply({ ...prompt }), 20000); tick(0)
  const next = { ...prompt, id: 'two', mode: 'execute', reason: '<b>build</b>' }
  await send(reply(next)); tick(0)
  assert.deepEqual(calls.at(-1).data, { sessionId: 'here', after: 'two' })
  await send(reply(null)); tick(0)
  await send(reply(null), 20000); tick(0)
  assert.deepEqual(calls.at(-1).data, { sessionId: 'here', after: '' })
  assert.deepEqual(seen, [prompt, next, null])
  assert.ok(calls.every(call => call.channel === '/fusion-vm' && call.method === 'watch'))
})

test('重新聚焦沿用待处理 id，停止后迟到的回复不能弹窗或继续监听', async t => {
  const { calls, seen, timers, send, tick, stop } = watcher(t, prompt.id)
  await send(reply(prompt), 20000); tick(0)
  assert.deepEqual(seen, [])
  stop()
  assert.equal(calls.at(-1).signal.aborted, true)
  await send(reply({ ...prompt, id: 'stale' }))
  assert.deepEqual(seen, []); assert.equal(timers.size, 0)
})

test('掉线、无效响应与过快的空心跳逐级退避，成功后复位，退避中可直接清理', async t => {
  const { seen, timers, send, tick, stop } = watcher(t)
  await send(new Error('offline')); tick(1000)
  await send({ ok: false }); tick(2000)
  await send(reply({ ...prompt, mode: 'grant' })); tick(4000)
  await send(reply(null)); tick(8000)
  await send(reply(null)); tick(16000)
  await send(reply(null)); tick(20000)
  assert.deepEqual(seen, [])
  await send(reply(prompt)); tick(0)
  await send(new Error('offline')); tick(1000)
  await send(new Error('offline')); stop()
  assert.equal(timers.size, 0)
  assert.deepEqual(seen, [prompt])
})

test('超时中止未返回的长等待，过期请求或中止后的迟到回复不唤起面板', async t => {
  const { calls, seen, send, tick } = watcher(t)
  tick(30000)
  assert.equal(calls[0].signal.aborted, true)
  await send(reply(prompt)); tick(1000)
  await send(reply({ ...prompt, expiresAt: 41000 })); tick(0)
  assert.ok(!seen.some(Boolean))
  assert.equal(calls.at(-1).data.after, prompt.id)
})

test('仅前台主会话监听，拒绝独立于管理请求；移交原生终端不视为拒绝', () => {
  const dock = between('return function Dock(', "inject: ['slots'")
  assert.match(dock, /removed \|\| subagent \? null : h\(Manager/)
  assert.match(dock, /activePanelId === null/)
  const observer = between('if (!online || !historyOpen || !conversation)', 'const onCommand =')
  assert.match(observer, /visibilityState === 'visible'/)
  assert.match(observer, /if \(foreground\(\)\) receive\(next\)/)
  assert.doesNotMatch(observer, /running|act\(/)
  const incoming = between('function receive(next)', 'async function dismiss()')
  assert.match(incoming, /show\(true\)/); assert.match(incoming, /act\('overview'\)/)
  assert.doesNotMatch(incoming, /act\('(connect|enable|authorize|retry)'|\.rpc\.call/)
  const dismiss = between('async function dismiss()', 'async function act(')
  assert.match(dismiss, /'decline', \{ sessionId, id \}, controller.signal/)
  assert.match(dismiss, /decline.current !== controller \|\| waiting.current !== prompt/)
  assert.doesNotMatch(dismiss, /token|manage|act\(/)
  assert.match(client, /onCancel: event => \{ event.preventDefault\(\); dismiss\(\) \}/)
  assert.match(client, /\['authorize', 'terminal'\][^;]+?\) hide\(\)/)
  assert.match(client, /h\('bdi', null, prompt.reason\)/)
})

const { accessState, serviceAccess, canControl, serviceReply, serviceDetail, serviceFailure } = runInNewContext(
  `${between('function accessState(', 'function Services(')}\n;({ accessState, serviceAccess, canControl, serviceDetail, serviceReply, serviceFailure })`, {}, { timeout: 500 })

test('服务仅可看日志、停止或重启；不确定状态不发出控制操作，控制需二次确认', () => {
  for (const state of ['starting', 'running', 'stopping', 'stopped', 'exited', 'failed', 'unknown']) {
    assert.equal(canControl(state, 'logs'), true)
    assert.equal(canControl(state, 'stop'), ['starting', 'running'].includes(state))
    assert.equal(canControl(state, 'restart'), ['running', 'stopped', 'exited', 'failed'].includes(state))
    assert.equal(canControl(state, 'start'), false)
  }
  const list = between('function Services(', 'function Connected(')
  assert.match(list, /ready = accessState\(s\).ready && !!s.lastProbe\?\.python3/)
  assert.match(list, /asking \? h\(Confirm/); assert.match(list, /submit: \(\) => run\(item, detail.op\)/)
  assert.match(list, /act\('service', \{ op, id: item.id, expectedStartedAt: item.startedAt \}\)/)
  assert.doesNotMatch(list, /command|textarea|input|localStorage/)
  assert.match(client, /serviceAccess\(s\) && !!s.services\?\.length && h\(Services/)
  assert.match(client, /service: _service, \.\.\.next/)
})

test('已验证且已授权时映射失效仍能查看和停止，不能重启；撤权或验证失效则收起服务', () => {
  const status = { token: 'grant', bound: true, mode: 'enabled', lastProbe: {}, profile: { remoteRoot: '/stale' }, mapping: null }
  const { ready } = accessState(status)
  assert.equal(ready, false); assert.equal(serviceAccess(status), true)
  assert.equal(canControl('running', 'logs', ready), true)
  assert.equal(canControl('running', 'stop', ready), true)
  assert.equal(canControl('running', 'restart', ready), false)
  assert.equal(canControl('exited', 'restart', ready), false)
  for (const change of [{ mode: 'readonly' }, { bound: false }, { token: null }, { lastProbe: null }, { restricted: 'blocked' }]) {
    assert.equal(serviceAccess({ ...status, ...change }), false)
  }
  assert.match(client, /if \(disabled \|\| !canControl\(item.state, op, ready\)\) return/)
})

test('服务操作失败后只将错误附在同一行，权限、启动轮次变化或行消失时改为面板顶部通用错误', () => {
  const row = { id: 'svc', startedAt: '2026-12-01T00:00:00Z' }
  const payload = { id: row.id, op: 'stop', expectedStartedAt: row.startedAt }
  const status = { token: 'grant', bound: true, mode: 'enabled', lastProbe: {}, services: [row] }
  const fail = snapshot => serviceFailure(snapshot, 'grant', payload, 'failure')
  assert.equal(fail(status).serviceError, 'failure')
  for (const change of [{ services: [] }, { services: [{ ...row, startedAt: 'new' }] }, { token: 'new' }, { mode: 'readonly' }]) {
    assert.equal(fail({ ...status, ...change }), null)
  }
  assert.equal(fail(undefined), null)
  assert.equal(serviceReply({ ...row, op: 'stop', token: 'grant' }, null), null)
  assert.match(client, /if \(!scoped\) setError\(t\('serviceChanged'\)\)/)
})

test('日志只属于同一份授权下的同一次启动，重启、收回权限或切换服务时旧日志和反馈失效', () => {
  const row = { id: 'svc', startedAt: '2026-12-01T00:00:00Z' }
  const intent = { ...row, token: 'grant', op: 'logs' }
  const service = { id: row.id, text: '<img>\noutput', truncated: true }
  const result = { token: 'grant', bound: true, lastProbe: {}, mode: 'enabled', services: [row], service }
  const detail = serviceReply(intent, result)
  assert.equal(detail.kind, 'logs'); assert.equal(detail.text, service.text); assert.equal(detail.truncated, true)
  for (const change of [{ mode: 'readonly' }, { bound: false }, { lastProbe: null }, { restricted: 'blocked' }, { token: 'new' }]) {
    assert.equal(serviceReply(intent, { ...result, ...change }), null)
    assert.equal(serviceDetail({ ...result, ...change }, row, detail), null)
  }
  assert.equal(serviceReply(intent, { ...result, services: [] }), null)
  assert.equal(serviceReply(intent, { ...result, service: { ...service, id: 'other' } }), null)
  const restarted = { ...row, startedAt: '2026-12-01T00:00:01Z' }
  const fresh = { ...result, services: [restarted] }
  assert.equal(serviceReply(intent, fresh), null)
  assert.equal(serviceDetail(fresh, restarted, detail), null)
  const updated = serviceReply({ ...intent, op: 'restart' }, { ...fresh, service: restarted })
  assert.equal(updated.kind, 'updated'); assert.equal(updated.text, undefined)
  assert.equal(serviceDetail(fresh, { ...restarted, id: 'another' }, updated), null)
  assert.equal(serviceDetail(fresh, restarted, serviceReply(intent, { serviceError: 'old' })), null)
})
