import test from 'node:test'
import assert from 'node:assert/strict'
import { ConnectionRequests, REQUEST_MS, requestOptions } from '../src/requests.js'

const create = () => ({ session: { id: 'test' } })
const options = requestOptions({ mode: 'read', reason: '查阅项目说明' })

test('连接请求只保留用途与权限，过期不能转为成功，短期拒绝不会重复打扰', async t => {
  assert.equal(REQUEST_MS, 180000)
  const r = new ConnectionRequests(), agent = create(), signal = new AbortController().signal
  t.after(() => r.dispose())
  const now = Date.now(), clock = t.mock.method(Date, 'now', () => now)
  const first = r.wait(agent, options, signal), { id, expiresAt } = r.current(agent)
  assert.equal(expiresAt, now + REQUEST_MS)
  clock.mock.mockImplementation(() => expiresAt)
  assert.equal(r.finish(agent, 'ready', id), true)
  assert.equal(await first, 'timeout'); assert.equal(await r.wait(agent, options, signal), 'timeout')
  clock.mock.mockImplementation(() => expiresAt + 30001)
  const next = r.wait(agent, options, signal), current = r.current(agent)
  assert.notEqual(current.id, id); assert.equal(r.finish(agent, 'declined', id), false)
  assert.equal(r.finish(agent, 'declined', current.id), true); assert.equal(await next, 'declined')
  assert.equal(await r.wait(agent, { ...options, mode: 'execute' }, signal), 'declined')
})

test('监听数有界，移除断开的观察者，不把相同会话 ID 的新实例当作旧实例', async t => {
  const r = new ConnectionRequests(), old = create(), newer = create(), controller = new AbortController()
  t.after(() => r.dispose())
  const observe = () => r.watch('test', '', () => newer, controller.signal)
  const waiting = Array.from({ length: 12 }, observe)
  assert.throws(observe, /过多/)
  const settled = Promise.allSettled(waiting)
  controller.abort(); assert.ok((await settled).every(row => row.status === 'rejected'))
  const signal = new AbortController().signal, observed = r.watch('test', '', () => newer, signal)
  const request = r.wait(old, options, signal)
  assert.equal(await observed, null)
  assert.equal(r.current(newer), null); assert.ok(r.current(old))
  const following = r.watch('test', r.current(old).id, () => old, signal)
  r.dispose(); assert.equal(await following, null); assert.equal(await request, 'disconnected')
  assert.equal(await r.wait(newer, options, signal), 'unavailable')
})

test('卸载时在没有连接请求的会话里也立即释放前台长等待', async () => {
  const r = new ConnectionRequests(), signal = new AbortController().signal
  const watched = r.watch('absent', '', () => undefined, signal)
  r.dispose(); assert.equal(await watched, null)
  assert.equal(await r.watch('absent', '', () => undefined, signal), null)
})
