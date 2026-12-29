import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { EventEmitter } from 'node:events'
import { readFileSync } from 'node:fs'
import { PassThrough } from 'node:stream'
import { test } from 'node:test'
import { VmServices, validateService } from '../src/services.js'
import { quote } from '../src/ssh.js'

const start = { action: 'start', name: '开发-api.v2_1', command: "echo 'fixture only'\nexit 0", cwd: "/tmp/a ' $()" }

// Synthetic transport only. A real child would keep both directions open
// until the supervisor (or the connection) exits.
function fixture(t, { onDisconnect, autoStart = true, autoStop = true } = {}) {
  const target = {}, calls = []
  const services = new VmServices(target, (to, script, tty) => {
    const proc = Object.assign(new EventEmitter(), {
      stdin: new PassThrough(), stdout: new PassThrough(), stderr: new PassThrough(),
      input: '', to, script, tty, kills: [], closed: false,
      frame(msg) { this.stdout.write(JSON.stringify(msg) + '\n') },
      log(chunk) { this.frame({ event: 'log', data: Buffer.from(chunk).toString('base64') }) },
      kill(sig) { this.kills.push(sig) },
      close(code = 0, signal = null) {
        if (this.closed) return
        this.closed = true
        this.exitCode = code
        this.signalCode = signal
        this.stdout.end(); this.stderr.end(); this.emit('close', code, signal)
      },
      exit(exitCode = 0, stopped = false) { this.frame({ event: 'exit', exitCode, stopped }); this.close() },
    })
    calls.push(proc)
    proc.stdin.on('data', chunk => { proc.input += chunk })
    if (autoStart) queueMicrotask(() => {
      proc.stdout.write('{"event":"sta')
      proc.stdout.write('rted"}\n')
    })
    proc.stdin.once('finish', () => {
      if (!autoStop || proc.closed) return
      if (autoStart) proc.exit(-15, true)
      else { proc.frame({ event: 'failed' }); proc.close() }
    })
    return proc
  }, onDisconnect)
  t.after(() => services.dispose())
  const run = (action, id, extra) => services.execute({ action, id, ...extra })
  return { services, calls, target, run }
}

test('严格限制字段、名称、字节数、id 和日志上限；映射前允许相对目录，执行前拒绝', async t => {
  const { services, calls } = fixture(t)
  const id = randomUUID(), relative = Object.freeze({ ...start, cwd: '子目录' })
  assert.equal(validateService(relative), relative)
  assert.doesNotThrow(() => validateService({ ...start, command: 'x'.repeat(32768), name: '中'.repeat(64) }))
  for (const bad of [null, [], {}, { action: 'toString' }, { action: 'list', id }, { action: 'stop', pid: 1 },
    { action: 'restart', id, command: 'replacement' }, { action: 'status', id: '123' }, { action: 'status', id, maxChars: 5 },
    ...[0, 32769, 1.5, '5', null].map(maxChars => ({ action: 'logs', id, maxChars })),
    ...['', 'a/b', 'a b', ';', 'a\n', 'a'.repeat(65)].map(name => ({ ...start, name })),
    ...[' ', null, 'x\0', '\udfff', '中'.repeat(10923)].map(command => ({ ...start, command })),
    { ...start, cwd: '/tmp\n' }, { ...start, id }, { ...start, password: 'no' }]) {
    assert.throws(() => validateService(bad))
  }
  await assert.rejects(services.execute(relative), /绝对/)
  await assert.rejects(services.execute(start, AbortSignal.abort()), /abort/i)
  assert.equal(calls.length, 0)
})

test('固定非 PTY 监护程序只用 stdin 收参；每会话隔离且快照没有指令或进程号', async t => {
  const { services, calls, target, run } = fixture(t)
  const pending = services.execute(start)
  assert.equal(services.list()[0].state, 'starting')
  await assert.rejects(services.execute(start), /同名/)
  const record = await pending, [proc] = calls
  assert.equal(record.state, 'running')
  assert.deepEqual(Object.keys(record).sort(), ['id', 'name', 'startedAt', 'state'])
  assert.equal(proc.to, target)
  assert.ok(!proc.tty && !proc.stdin.writableEnded)
  assert.equal(proc.script, `exec python3 -I -c ${quote(readFileSync(new URL('../src/supervisor.py', import.meta.url), 'utf8'))}`)
  assert.equal(proc.input, JSON.stringify({ command: start.command, cwd: start.cwd }) + '\n')
  assert.deepEqual(await services.execute({ action: 'list' }), { services: [record] })
  services.list()[0].state = 'failed'
  assert.deepEqual(await run('status', record.id), record)
  await assert.rejects(fixture(t).run('stop', record.id), /本会话/)
  const stopped = await run('stop', record.id)
  assert.equal(stopped.state, 'stopped')
  assert.ok(stopped.endedAt && proc.stdin.writableEnded)
  assert.deepEqual(await run('stop', record.id), stopped)
})

test('日志按 UTF-8 合并、去控制符、只保留有界尾部；业务输出不能伪造状态', async t => {
  const { services, calls, run } = fixture(t)
  const { id } = await services.execute(start), [proc] = calls
  proc.stderr.write('private SSH diagnostic')
  proc.log('{"event":"exit"}\n\x1b[32m')
  const bytes = Buffer.from('中文🧭')
  proc.log(bytes.subarray(0, 2)); proc.log(bytes.subarray(2))
  proc.log('\x1b[0m\x00\u202e\x7f')
  assert.deepEqual(await run('logs', id), { id, text: '{"event":"exit"}\n中文🧭', truncated: false })
  assert.deepEqual(await run('logs', id, { maxChars: 1 }), { id, text: '🧭', truncated: true })
  assert.equal((await run('status', id)).state, 'running')
  for (let i = 0; i < 10; i++) proc.log('x'.repeat(8192))
  proc.log('tail')
  const output = await run('logs', id)
  assert.equal(output.truncated, true)
  assert.equal(output.text.length, 4096)
  assert.ok(output.text.endsWith('tail'))
  assert.equal((await run('logs', id, { maxChars: 32768 })).text.length, 32768)
})

test('重启只复用原始参数，须等退出确认和 SSH 关闭；竞态不会双开', async t => {
  const { services, calls, run } = fixture(t, { autoStop: false })
  const args = { ...start }, { id } = await services.execute(args)
  calls[0].log('old')
  args.command = 'changed'
  const restart = run('restart', id)
  assert.ok(calls[0].stdin.writableEnded)
  assert.equal((await run('status', id)).state, 'stopping')
  await assert.rejects(run('restart', id), /切换/)
  calls[0].frame({ event: 'exit', exitCode: -15, stopped: true })
  await Promise.resolve()
  assert.equal(calls.length, 1)
  calls[0].close()
  const next = await restart
  assert.equal(next.id, id)
  assert.equal(next.state, 'running')
  assert.equal(calls[1].input, calls[0].input)
  assert.equal((await run('logs', id)).text, '')
  calls[1].exit()
  assert.equal((await run('status', id)).state, 'exited')
  assert.equal((await run('restart', id)).id, id)
  calls[2].exit()
})

test('相同毫秒内连续重启的启动标记仍可区分，避免旧窗口操作下一轮运行', async t => {
  const fixed = Date.now()
  t.mock.method(Date, 'now', () => fixed)
  const { services, run } = fixture(t)
  const first = await services.execute(start)
  const second = await run('restart', first.id)
  const third = await run('restart', second.id)
  assert.equal(third.id, first.id)
  assert.ok(third.startedAt > second.startedAt && second.startedAt > first.startedAt)
})

test('业务 255 不触发收权；SSH 255 只通知一次，不等待可能反向等待的清理', async t => {
  let lost = 0
  const { services, calls, run } = fixture(t, { onDisconnect: async () => { lost++; await pending } })
  const { id } = await services.execute(start)
  calls[0].exit(255)
  assert.equal((await run('status', id)).exitCode, 255)
  assert.equal(lost, 0)
  await run('restart', id)
  await services.execute({ ...start, name: 'other' })
  const pending = run('restart', id)
  calls[1].close(255); calls[2].close(255)
  assert.equal((await pending).state, 'unknown')
  assert.equal(lost, 1)
  assert.equal(calls.length, 3)
  await assert.rejects(run('restart', id), /未知/)
  await assert.rejects(services.execute(start), /同名/)
})

test('非法、截断和未确认的监护响应不冒充成功，不自动重启', async t => {
  for (const bad of ['garbage\n', 'x'.repeat(17000), '{"event":"exit"}', '{"event":"unknown"}\n', '']) {
    const { services, calls, run } = fixture(t)
    const { id } = await services.execute(start)
    calls[0].stdout.write(bad); calls[0].close()
    assert.equal((await run('status', id)).state, 'unknown')
    await assert.rejects(run('restart', id), /未知/)
    assert.equal(calls.length, 1)
  }
})

test('限制活动数量并淘汰最早的已结束记录，不淘汰运行中服务', async t => {
  const { services, calls, run } = fixture(t)
  for (let i = 0; i < 4; i++) await services.execute({ ...start, name: `job${i}` })
  await assert.rejects(services.execute(start), /最多/)
  const first = services.list()[0]
  calls[0].exit()
  for (let i = 0; i < 16; i++) {
    await services.execute(start)
    calls.at(-1).exit()
  }
  assert.equal(services.list().length, 19)
  await assert.rejects(run('status', first.id), /没有/)
  assert.equal(services.list().filter(item => item.state === 'running').length, 3)
})

test('取消启动或释放时关闭各自的控制管道并且不再受理新请求', async t => {
  const controller = new AbortController()
  const pending = fixture(t, { autoStart: false })
  const result = pending.services.execute(start, controller.signal)
  controller.abort()
  await assert.rejects(result, /abort/i)
  assert.ok(pending.calls[0].stdin.writableEnded)
  const { services, calls } = fixture(t)
  await services.execute(start)
  await services.execute({ ...start, name: 'other' })
  const disposing = services.dispose()
  assert.equal(services.dispose(), disposing)
  await assert.rejects(services.execute(start), /关闭/)
  await disposing
  assert.ok(calls.every(p => p.closed && p.stdin.writableEnded))
  assert.deepEqual(services.list(), [])
})

test('重启等待期间取消或释放管理器，不再发起新的启动', async t => {
  for (const dispose of [false, true]) {
    const { services, calls } = fixture(t, { autoStop: false })
    const { id } = await services.execute(start)
    const controller = new AbortController()
    const restart = services.execute({ action: 'restart', id }, controller.signal)
    if (dispose) void services.dispose()
    else controller.abort()
    calls[0].exit(-15, true)
    await assert.rejects(restart)
    assert.equal(calls.length, 1)
  }
})

test('输出管道先断流即触发限时回收，不继续把无监护的服务显示为运行中', async t => {
  const { services, calls, run } = fixture(t, { autoStop: false })
  const { id } = await services.execute(start)
  const [proc] = calls
  await new Promise(resolve => { proc.stdout.once('end', resolve); proc.stdout.end() })
  assert.ok(proc.stdin.writableEnded)
  assert.equal((await run('status', id)).state, 'stopping')
  proc.close()
  assert.equal((await run('status', id)).state, 'unknown')
})

test('握手与停止都限时，即使 SSH 不发 close 也不死锁或假报成功', async t => {
  t.mock.timers.enable({ apis: ['setTimeout'] })
  for (const autoStart of [false, true]) {
    const { services, calls, run } = fixture(t, { autoStart, autoStop: false })
    const started = services.execute(start)
    const pending = autoStart ? run('restart', (await started).id) : started
    t.mock.timers.tick(12000)
    t.mock.timers.tick(1500)
    assert.equal((await pending).state, 'unknown')
    assert.deepEqual(calls[0].kills, ['SIGTERM', 'SIGKILL'])
    assert.equal(calls.length, 1)
  }
})
