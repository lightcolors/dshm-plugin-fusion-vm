import test from 'node:test'
import assert from 'node:assert/strict'
import { EventEmitter } from 'node:events'
import { PassThrough, Readable } from 'node:stream'
import { randomUUID } from 'node:crypto'
import { createRequire } from 'node:module'
import { readFile } from 'node:fs/promises'
import { runInNewContext } from 'node:vm'
import { FusionController, channel } from '../src/controller.js'
import { FusionBridge } from '../src/bridge.js'
import { ConnectionRequests } from '../src/requests.js'
import { DEFAULT_KEY, PROBE } from '../src/ssh.js'
import { apply, inject } from '../index.js'

const owner = { principal: { kind: 'owner' } }
const profile = { address: 'dev@192.168.56.20:2222', name: 'Development', key: DEFAULT_KEY, localRoot: '/project', remoteRoot: '/home/dev/my project' }
const fingerprint = 'SHA256:' + 'F'.repeat(43)
const clientFingerprint = 'SHA256:' + 'C'.repeat(43)
const publicKey = 'ssh-ed25519 ' + Buffer.concat([Buffer.from('0000000b7373682d6564323535313900000020', 'hex'), Buffer.alloc(32, 3)]).toString('base64')
const signal = () => new AbortController().signal
function agentOf(id) {
  const effects = new Set()
  return { id, session: { id, header: {} }, ctx: {
    effect(start) {
      const stop = start()
      const detach = async () => { if (effects.delete(detach)) await stop() }
      effects.add(detach); return detach
    },
    dispose: () => Promise.all([...effects].reverse().map(stop => stop())),
  } }
}

function fixture(t, options = {}) {
  const agent = agentOf('s1'), other = agentOf('s2')
  const accounts = new Map([['s1', agent], ['s2', other]])
  const state = { trusted: true, authorized: true, key: true, cwd: '/project', calls: [], jobs: [], panels: new Map(),
    route: new Map(), failures: false, scan: 0, fingerprint, clientFingerprint, grants: new Map(), rows: new Map(), ...options }
  const ctx = {
    agents: { get: id => accounts.get(id) },
    sandboxPolicy: { resolve: () => ({ mode: state.restrict ? 'workspace-write' : 'danger-full-access' }) },
    permissionPresets: { current: () => state.preset ?? 'danger-full-access' },
    storageDomain: { async open(spec) {
      assert.equal(spec.name, 'local_fusion_vm_automation')
      if (state.storageError) throw new Error('sensitive storage details')
      const parse = spec.tables.grants.valueSchema.parse
      const table = {
        get: key => state.grants.has(key) ? parse(state.grants.get(key)) : undefined,
        put: async (key, value) => state.grants.set(key, structuredClone(parse(value))),
        delete: async key => {
          if (state.cannotDelete) throw new Error('private backend detail')
          state.grants.delete(key)
        },
      }
      return { table: () => table, async close() {} }
    } },
    workingDirectory: { get: () => state.cwd, host: () => state.foreign }, get(k) { return this[k] },
  }
  function launch(target, cmd) {
    const child = Object.assign(new EventEmitter(), { stdin: new PassThrough(), stdout: new PassThrough(), stderr: new PassThrough(),
      exitCode: null, signalCode: null, kill() { finish(1) } })
    function finish(code, out = '', err = '') {
      if (child.exitCode != null) return
      child.stdout.end(out); child.stderr.end(err); child.exitCode = code; child.emit('close', code)
    }
    if (cmd.startsWith('exec python3 -I -c ') && cmd.includes('def supervise(')) {
      const frame = event => child.stdout.write(JSON.stringify(event) + '\n')
      child.stdin.once('data', bytes => {
        state.jobs.push({ input: JSON.parse(bytes), child, disconnect: () => finish(255), frame })
        if (!state.slowStart) queueMicrotask(() => frame({ event: 'started' }))
      })
      child.stdin.once('finish', () => {
        if (child.exitCode !== null) return
        frame(state.slowStart ? { event: 'failed' } : { event: 'exit', exitCode: -15, stopped: true })
        finish(0)
      })
      return child
    }
    child.stdin.on('finish', () => {
      state.calls.push({ target, cmd })
      if (state.failures) return finish(255, '', 'Host key verification failed.')
      if (!state.authorized) return finish(255, '', 'Permission denied (publickey,password)')
      if (cmd === PROBE) return finish(0, `FUSION_HOME:/home/dev\nFUSION_VM_V1\nLinux\n${target.user}\naarch64\n${state.noPython ? 'no-python' : 'python3'}\n`)
      if (cmd.includes('python3 -I')) {
        const { path } = JSON.parse(child.stdin.read().toString())
        return finish(0, JSON.stringify({ path, revision: '2'.repeat(64), content: 'file' }))
      }
      if (state.badPath && cmd.includes('test -x')) return finish(1)
      finish(0, 'ok')
    })
    return child
  }
  const bridge = new FusionBridge(ctx.sandboxPolicy, launch)
  const rows = state.rows
  const profiles = { async list() { return [...rows.values()] }, async save(row) {
    const profile = { ...row, id: row.id || randomUUID() }; rows.set(profile.id, profile); return profile
  }, async remove(id) { rows.delete(id) }, async dispose() {} }
  const pairing = {
    async identities() { state.picked = true; return ['work_key'] },
    async verifyIdentity(target, value) {
      assert.equal(target.key, DEFAULT_KEY); assert.equal(value, state.clientFingerprint)
      if (state.badKey) throw new Error('密钥不匹配')
    },
    async key(target, generate) {
      if (generate) { state.generated = target; state.key = true }
      return state.key ? { exists: true, publicKey, fingerprint: state.clientFingerprint } : { exists: false }
    },
    async scan() { state.scan++; if (state.wait) await state.wait; if (state.networkDown) throw new Error('无法到达虚拟机。'); return { trusted: state.trusted, fingerprint: state.fingerprint } },
    async trust(target, expected) {
      if (expected !== state.fingerprint) throw new Error('主机指纹已变化。')
      state.trusted = true; return { trusted: true, fingerprint: expected }
    },
  }
  const panel = {
    async open(agent, target, opts) { state.panels.set(agent, { target, ...opts }) },
    async close(agent) { state.panels.delete(agent) }, status(agent) { return { open: state.panels.has(agent) } },
    async dispose() { state.panels.clear() },
  }
  const routing = {
    async enable(agent, mapping, run) { state.route.set(agent, { mapping, run }) },
    active: agent => state.route.has(agent), async disable(agent) { state.route.delete(agent) }, async dispose() { state.route.clear() },
  }
  const requests = new ConnectionRequests({ timeout: options.expire ?? 3000, watchMs: 200 })
  const core = new FusionController(ctx, { bridge, profiles, pairing, panel, routing, requests, canInvite: () => !state.headless })
  t.after(() => core.dispose())
  const rpc = (action, data = {}, who = agent, peer = owner) => core.rpc('manage', { action, sessionId: who.session.id, ...data }, signal(), peer)
  const view = async (who = agent) => {
    const result = await rpc('overview', {}, who); assert.equal(result.ok, true, result.error?.message); return result.value
  }
  const run = async (action, data = {}, who = agent) => {
    const result = await rpc(action, { token: (await view(who)).token, ...data }, who)
    if (!result.ok) throw new Error(result.error.message)
    return result.value
  }
  const connect = (p = profile) => run('connect', { profile: p })
  const tool = (name, args = {}, who = agent) => core.tool(name, args, { signal: signal(), agent: who })
  const command = rawInput => core.command({ agent, signal: signal(), rawInput })
  const call = (name, args = {}, who = agent, cancel = signal()) => core.agentCall(name, args, { signal: cancel, agent: who })
  const invite = async (after = '', who = agent) => {
    const result = await core.rpc('watch', { sessionId: who.id, after }, signal(), owner)
    assert.equal(result.ok, true, result.error?.message)
    return result.value.request
  }
  const settings = (input = {}, peer = owner) => core.rpc('automation', input, signal(), peer)
  return { ctx, core, state, agent, other, rpc, view, run, connect, tool, command, accounts, call, invite, settings }
}

async function optIn(f, draft = profile) {
  const saved = (await f.run('save', { profile: draft })).saved
  const { revision, selected } = (await f.settings()).value
  assert.equal(selected, '')
  const result = await f.settings({ revision, profile: saved })
  assert.equal(result.ok, true, result.error?.message)
  assert.equal(result.value.selected, saved.id)
  assert.notEqual(result.value.revision, revision)
  assert.equal(f.state.calls.at(-1).cmd, PROBE)
  assert.equal((await f.view()).bound, false)
  return saved
}

test('自动授权默认关闭，仅所有者可对完整已保存档案验证开启，拒绝伪造及过期写入', async t => {
  const f = fixture(t, { headless: true })
  const saved = (await f.tool('vm_profiles', { action: 'save', ...profile, automatic: true })).profile
  const { revision, selected } = (await f.settings()).value
  assert.equal(selected, '')
  assert.equal((await f.call('vm_request')).outcome, 'unavailable')
  const input = { revision, profile: saved }
  assert.equal((await f.settings(input, { principal: { kind: 'guest' } })).ok, false)
  assert.equal((await f.settings({ ...input, sessionId: f.agent.id })).ok, false)
  assert.equal((await f.settings({ ...input, profile: { ...saved, key: 'other' } })).ok, false)
  assert.equal((await f.settings({ ...input, profile: { ...saved, password: 'no' } })).ok, false)
  assert.equal((await f.rpc('automation', input)).ok, false)
  await assert.rejects(f.call('vm_profiles', { action: 'automation', ...input }))
  assert.equal(f.state.scan, 0)
  const result = await f.settings(input)
  assert.equal(result.ok, true)
  assert.equal((await f.settings({ revision, profile: null })).ok, false)
  assert.equal((await f.settings({ ...input, revision: result.value.revision })).ok, false)
  assert.deepEqual(f.state.grants.get('default'), { profile: saved, keyFingerprint: clientFingerprint, hostFingerprint: fingerprint })
  assert.equal(f.state.calls.length, 1)
})

test('DSH 授权存储独立于档案，能重开、校验、清除和释放', { skip: !process.env.DSH_INSTALL_DIR }, async t => {
  const resolve = createRequire(process.env.DSH_INSTALL_DIR + '/package.json').resolve
  const { DomainFacility, defineDomain } = await import(resolve('@deepseek-ai/dsh-storage-domain'))
  const data = { tables: { grants: {} }, global: null }
  const kv = { async open(descriptor) {
    assert.equal(descriptor.name, 'local_fusion_vm_automation')
    return {
      loadAll: async () => structuredClone(data),
      async putRecord(table, id, value) { data.tables[table][id] = structuredClone(value) },
      async deleteRecord(table, id) { delete data.tables[table][id] },
      async close() {},
    }
  } }
  const facility = new DomainFacility({ storage: { backend: { get: () => ({ kv }) } }, emit() {}, logger: { warn() {} } }, { backend: 'isolated' })
  const rows = new Map()
  function open() {
    const f = fixture(t, { rows, headless: true })
    f.ctx.storageDomain = { open: spec => facility.open(defineDomain(spec)) }
    return f
  }
  const f = open(), saved = await optIn(f)
  assert.deepEqual(data.tables.grants.default.profile, saved)
  await f.core.dispose()
  assert.equal(facility.get('local_fusion_vm_automation'), undefined)
  const g = open()
  assert.equal((await g.call('vm_request')).mode, 'enabled')
  const { revision } = (await g.settings()).value
  const previous = structuredClone(data.tables.grants.default)
  assert.equal((await g.settings({ revision, profile: null })).ok, true)
  assert.deepEqual(data.tables.grants, {})
  await g.core.dispose()
  data.tables.grants.default = { ...previous, hostFingerprint: '' }
  const invalid = open()
  assert.equal((await invalid.call('vm_request')).ready, false)
  assert.equal(invalid.state.scan, 0)
})

test('自动授权跨实例保留但不继承绑定，静默状态不拨号，只读后按需升级且不回放', async t => {
  const f = fixture(t, { headless: true })
  const saved = await optIn(f)
  const { rows, grants } = f.state
  await f.core.dispose()
  const g = fixture(t, { rows, grants, headless: true })
  assert.equal((await g.settings()).value.selected, saved.id)
  assert.equal((await g.call('vm_status', { request: 'none' })).bound, false)
  assert.equal(g.state.scan, 0)
  const read = await g.call('vm_status')
  assert.equal(read.mode, 'readonly'); assert.equal(read.automatic, true)
  const granted = await g.call('vm_exec', { command: 'echo hello' })
  assert.equal(granted.executed, false); assert.equal(granted.ready, true); assert.equal(granted.mode, 'enabled')
  assert.equal(granted.target, profile.address); assert.equal(granted.mapping.remoteRoot, profile.remoteRoot)
  assert.equal(granted.backend, 'local'); assert.equal(g.state.panels.size + g.state.route.size, 0)
  assert.deepEqual(g.state.calls.map(c => c.cmd), [PROBE, PROBE])
  assert.equal((await g.call('vm_request')).ready, true)
  assert.equal((await g.call('vm_exec', { command: 'echo hello' })).exitCode, 0)
  assert.equal(g.state.calls.length, 3)
  assert.equal((await g.call('vm_status', { request: 'none' }, g.other)).bound, false)
  assert.equal((await fixture(t, { rows }).settings()).value.selected, '')
})

test('不自动信任、生成或安装密钥；登录、主机及密钥核验失败不保存也不自动授权', async t => {
  for (const options of [{ key: false }, { badKey: true }, { trusted: false }, { networkDown: true }, { authorized: false }]) {
    const f = fixture(t, { headless: true, ...options })
    const saved = (await f.run('save', { profile })).saved
    const result = await f.settings({ revision: (await f.settings()).value.revision, profile: saved })
    assert.equal(result.ok, false); assert.equal(f.state.grants.size, 0)
    assert.equal(f.state.generated, undefined); assert.equal(f.state.panels.size, 0)
  }
  for (const change of [{ fingerprint: clientFingerprint }, { clientFingerprint: fingerprint }, { trusted: false }, { authorized: false }]) {
    const f = fixture(t, { headless: true })
    await optIn(f); Object.assign(f.state, change)
    assert.equal((await f.call('vm_request')).outcome, 'unavailable')
    assert.equal((await f.view()).bound, false)
    assert.equal(f.state.calls.length, change.authorized === false ? 2 : 1)
  }
})

test('自动授权排除自动审核、缺失权限服务、分支、子会话、工作区不符和其他远程主机', async t => {
  const f = fixture(t, { headless: true })
  await optIn(f)
  for (const header of [{ origin: 'side' }, { origin: 'subagent' }, { origin: 'rewind' }, { parentSession: 'main' }]) {
    f.agent.session.header = header
    assert.equal((await f.call('vm_request')).ready, false)
  }
  f.agent.session.header = {}
  f.state.preset = 'auto'; assert.equal((await f.call('vm_request')).ready, false)
  f.state.preset = undefined; f.state.cwd = '/elsewhere'; assert.equal((await f.call('vm_request')).ready, false)
  f.state.cwd = '/project'; f.state.foreign = true; await assert.rejects(f.call('vm_request'), /本机工作区/)
  f.state.foreign = false; f.state.restrict = true; await assert.rejects(f.call('vm_request'), /完全访问/)
  f.state.restrict = false; delete f.ctx.permissionPresets
  assert.equal((await f.call('vm_request')).ready, false)
  assert.equal(f.state.scan, 1)
})

test('仅升级已验证的同一档案，绝不切换手动绑定或干预其他手动授权', async t => {
  const f = fixture(t, { headless: true })
  const saved = await optIn(f)
  await f.connect(saved)
  assert.equal((await f.call('vm_request')).mode, 'enabled')
  const another = { ...profile, address: 'other@10.0.0.10:22' }
  await f.run('connect', { profile: another }, f.other)
  assert.equal((await f.call('vm_request', {}, f.other)).ready, false)
  await f.run('enable', {}, f.other)
  const { revision } = (await f.settings()).value
  assert.equal((await f.settings({ revision, profile: null })).value.selected, '')
  assert.equal((await f.view()).bound, false)
  const manual = await f.view(f.other)
  assert.equal(manual.target, another.address); assert.equal(manual.mode, 'enabled')
})

test('修改或删除指定档案撤销所有自动会话；改回原值不会恢复', async t => {
  for (const remove of [false, true]) {
    const f = fixture(t, { headless: true })
    const saved = await optIn(f)
    assert.equal((await f.call('vm_request')).mode, 'enabled')
    assert.equal((await f.call('vm_request', { mode: 'read' }, f.other)).mode, 'readonly')
    await f.run('terminal')
    if (remove) await f.run('remove', { id: saved.id }, f.other)
    else {
      await f.call('vm_profiles', { action: 'save', ...saved, remoteRoot: '/tmp/new' })
      await f.call('vm_profiles', { action: 'save', ...saved })
    }
    assert.equal((await f.settings()).value.selected, '')
    assert.equal(f.state.grants.size + f.state.panels.size, 0)
    for (const who of [f.agent, f.other]) assert.equal((await f.view(who)).bound, false)
  }
})

test('会话手动恢复只读、断开、权限降级和 SSH 中断后不能再次自动执行', async t => {
  for (const reason of ['readonly', 'off', 'preset', 'event', 'cwd', 'loss']) {
    const f = fixture(t, { headless: true })
    await optIn(f)
    assert.equal((await f.call('vm_request')).mode, 'enabled')
    if (reason === 'preset' || reason === 'cwd') {
      f.state.preset = reason === 'preset' ? 'auto' : undefined
      if (reason === 'cwd') f.state.cwd = '/other'
      await assert.rejects(f.call('vm_exec', { command: 'never' }))
      f.state.preset = undefined; f.state.cwd = '/project'
    } else if (reason === 'event') f.core.restrict(f.agent.session, true)
    else if (reason === 'loss') {
      f.state.failures = true; await assert.rejects(f.call('vm_connect')); f.state.failures = false
      await f.run('check')
    } else await f.run(reason)
    assert.equal((await f.call('vm_request')).ready, false, reason)
    assert.equal(f.state.scan, 2); assert.ok((await f.settings()).value.selected)
    assert.equal((await f.call('vm_request', {}, f.other)).mode, 'enabled')
  }
})

test('存储不可读时仅手动；关闭写入失败也先撤权、暂停自动化并允许重试', async t => {
  const f = fixture(t, { headless: true, storageError: true })
  const unavailable = await f.settings()
  assert.equal(unavailable.ok, false); assert.doesNotMatch(unavailable.error.message, /sensitive/)
  assert.equal((await f.call('vm_request')).outcome, 'unavailable')
  f.state.storageError = false
  await optIn(f)
  assert.equal((await f.call('vm_request')).mode, 'enabled')
  const disable = async () => f.settings({ revision: (await f.settings()).value.revision, profile: null })
  f.state.cannotDelete = true
  assert.match((await disable()).error.message, /暂停/)
  assert.equal((await f.view()).bound, false)
  assert.equal((await f.settings()).value.suspended, true)
  assert.equal((await f.call('vm_request', {}, f.other)).ready, false)
  f.state.cannotDelete = false
  assert.equal((await disable()).value.selected, '')
  assert.equal(f.state.grants.size, 0)
})

test('验证失败回到正常人工请求，拒绝后不因网络恢复自动放行', async t => {
  const f = fixture(t)
  await optIn(f); f.state.networkDown = true
  const waiting = f.call('vm_request'), prompt = await f.invite()
  assert.equal(prompt.mode, 'execute'); assert.equal((await f.view()).bound, false)
  await f.core.rpc('decline', { sessionId: f.agent.id, id: prompt.id }, signal(), owner)
  assert.equal((await waiting).outcome, 'declined')
  f.state.networkDown = false
  assert.equal((await f.call('vm_request')).outcome, 'declined'); assert.equal(f.state.scan, 2)
})

test('开启验证期间档案发生变化，旧页面不能保存授权', async t => {
  const f = fixture(t)
  const saved = (await f.run('save', { profile })).saved
  const { promise, resolve } = Promise.withResolvers()
  f.state.wait = promise
  const pending = f.settings({ revision: (await f.settings()).value.revision, profile: saved })
  await new Promise(r => setImmediate(r)); assert.equal(f.state.scan, 1)
  await f.call('vm_profiles', { action: 'save', ...saved, address: 'dev@10.0.0.20' })
  resolve(); assert.equal((await pending).ok, false); assert.equal(f.state.grants.size, 0)
})

test('验证进行中不重复拨号，关闭、断开、取消或切换权限后不绑定', async t => {
  for (const reason of ['disable', 'off', 'abort', 'preset']) {
    const f = fixture(t, { headless: true })
    await optIn(f)
    const { promise, resolve } = Promise.withResolvers(), controller = new AbortController()
    f.state.wait = promise
    const result = f.call('vm_request', {}, f.agent, controller.signal)
    await new Promise(r => setImmediate(r)); assert.equal(f.state.scan, 2)
    assert.equal((await f.call('vm_request')).ready, false)
    if (reason === 'disable') assert.equal((await f.settings({ revision: (await f.settings()).value.revision, profile: null })).ok, true)
    if (reason === 'off') await f.command('off')
    if (reason === 'abort') controller.abort()
    if (reason === 'preset') f.state.preset = 'auto'
    resolve()
    if (reason === 'abort') await assert.rejects(result, { name: 'AbortError' })
    else assert.equal((await result).ready, false)
    assert.equal((await f.view()).bound, false); assert.equal(f.state.scan, 2)
  }
})

test('未绑定的状态请求等待用户连接，静默检查不弹窗，只读完成不申请执行或切换 Bash', async t => {
  const { agent, call, core, invite, view, connect, state } = fixture(t)
  const silent = await call('vm_status', { request: 'none' })
  assert.equal(silent.bound, false); assert.equal(core.requests.current(agent), null)
  const watching = invite(), pending = call('vm_status')
  const prompt = await watching
  assert.equal(prompt.mode, 'read'); assert.equal(prompt.reason, '')
  assert.deepEqual(Object.keys(prompt).sort(), ['expiresAt', 'id', 'mode', 'reason'])
  assert.equal((await view()).busy, false); assert.equal(state.scan, 0); assert.equal(state.calls.length, 0)
  const dismissed = invite(prompt.id)
  await connect()
  const status = await pending
  assert.equal(status.bound, true); assert.equal(status.mode, 'readonly'); assert.equal(status.target, profile.address)
  assert.equal(await dismissed, null); assert.equal(state.panels.size + state.route.size, 0)
  assert.equal(state.calls.length, 1); assert.equal(state.calls[0].cmd, PROBE)
  assert.equal((await call('vm_request', { mode: 'read' })).ready, true)
  assert.equal((await call('vm_status')).mode, 'readonly')
})

test('执行请求等待本人授权：不会回放旧命令、提交其他操作或降级至本机', async t => {
  const { core, call, invite, agent, state, connect, run, view } = fixture(t)
  const args = { command: 'echo private-argument', cwd: 'src' }
  const waiting = call('vm_exec', args), prompt = await invite()
  assert.equal(prompt.mode, 'execute'); assert.ok(!JSON.stringify(prompt).includes('private-argument'))
  await connect()
  assert.equal((await view()).mode, 'readonly'); assert.equal(core.requests.current(agent), prompt)
  const stale = (await view()).token
  await run('enable')
  const ready = await waiting
  assert.equal(ready.ready, true); assert.equal(ready.executed, false); assert.equal(ready.target, profile.address)
  assert.match(ready.message, /继续原任务/); assert.equal(ready.mapping.remoteRoot, profile.remoteRoot)
  assert.equal(core.requests.current(agent), null); assert.equal(state.calls.length, 1)
  assert.equal(state.panels.size + state.route.size + state.jobs.length, 0)
  assert.notEqual(stale, (await view()).token)
  assert.equal((await call('vm_exec', args)).exitCode, 0); assert.equal(state.calls.length, 2)
  assert.match(state.calls.at(-1).cmd, /my project\/src/)
})

test('首次公钥配对与返回修改不代替授权，复检后只按实际权限唤醒', async t => {
  const { call, invite, agent, core, state, connect, run } = fixture(t, { authorized: false })
  const waiting = call('vm_request', { reason: '在 Linux 上运行测试' })
  const prompt = await invite()
  assert.equal((await connect()).pending.phase, 'authorize')
  await run('off'); assert.equal(core.requests.current(agent), prompt)
  assert.equal((await connect()).pending.phase, 'authorize')
  await run('authorize'); assert.equal(state.panels.size, 1)
  state.panels.clear(); state.authorized = true
  assert.equal((await run('retry')).mode, 'readonly'); assert.equal(core.requests.current(agent), prompt)
  await run('enable'); assert.equal((await waiting).mode, 'enabled')
})

test('仅当前会话本人能看到并拒绝请求；过期、伪造和跨会话回答无效，拒绝后不会马上重弹', async t => {
  const { call, core, invite, agent, other, state, ctx } = fixture(t)
  ctx.sessionController = { resolveAgent: () => assert.fail('watch 不得恢复会话') }
  const rpc = (method, data, peer = owner) => core.rpc(method, { sessionId: agent.id, ...data }, signal(), peer)
  const waiting = call('vm_service', { action: 'start', name: 'test', command: 'private-text' })
  const { id } = await invite()
  const guest = { principal: { kind: 'guest' } }
  for (const [method, data, peer] of [['watch', { after: '' }, guest], ['decline', { id }, guest],
    ['decline', { id, ready: true }], ['accept', { id }], ['watch', { after: '', token: 'x' }]]) {
    assert.equal((await rpc(method, data, peer)).ok, false)
  }
  for (const sessionId of [other.id, 'missing']) {
    assert.equal((await rpc('watch', { after: id, sessionId })).value.request, null)
    assert.equal((await rpc('decline', { id, sessionId })).value.cancelled, false)
  }
  assert.equal((await rpc('decline', { id: randomUUID() })).value.cancelled, false)
  assert.equal((await rpc('decline', { id })).value.cancelled, true)
  assert.equal((await rpc('decline', { id })).value.cancelled, false)
  const result = await waiting
  assert.equal(result.outcome, 'declined'); assert.equal(result.executed, false); assert.match(result.message, /停止/)
  assert.equal((await call('vm_request')).outcome, 'declined'); assert.equal(core.requests.current(agent), null)
  assert.equal(state.jobs.length + state.calls.length + state.scan, 0)
})

test('拒绝伪造或子会话、非本机工作区、无界面和不合规请求，不连接虚拟机', async t => {
  const { ctx, call, agent, other, state, core } = fixture(t)
  const unavailable = async who => assert.equal((await call('vm_request', {}, who)).outcome, 'unavailable')
  await unavailable(agentOf(agent.id))
  for (const header of [{ origin: 'subagent' }, { delegationDepth: 1 }]) { agent.session.header = header; await unavailable(agent) }
  agent.session.header = {}; agent.options = { subagentDepth: 1 }; await unavailable(agent)
  agent.options = {}; ctx.subagents = { rootOf: () => other }; await unavailable(agent)
  ctx.subagents.rootOf = () => { throw new Error() }; await unavailable(agent)
  ctx.subagents.rootOf = () => agent; state.foreign = 'remote'
  await assert.rejects(call('vm_request'), /本机工作区/); state.foreign = undefined; state.restrict = true
  await assert.rejects(call('vm_request'), /完全访问/); state.restrict = false; state.headless = true
  await unavailable(agent)
  for (const reason of ['a'.repeat(121), 'a\nb', 'x\u202e', '\udfff']) await assert.rejects(call('vm_request', { reason }), /120/)
  await assert.rejects(call('vm_service', { action: 'start', name: 'invalid' }), /命令/)
  assert.equal(core.requests.current(agent), null); assert.equal(state.scan, 0)
})

test('取消上层调用、连接超时、切换用户或关闭会话均终止等待，不在之后补跑', async t => {
  const { agent, call, core, invite, state } = fixture(t, { expire: 50 })
  const controller = new AbortController()
  const pending = call('vm_write', { path: '/test', content: 'hidden' }, agent, controller.signal)
  const prompt = await invite(); assert.equal(prompt.mode, 'execute')
  controller.abort(); await assert.rejects(pending, /abort/i); assert.equal(core.requests.current(agent), null)
  const timed = await call('vm_terminal', { action: 'open' })
  assert.equal(timed.outcome, 'timeout'); assert.equal(state.calls.length, 0)
  for (const reason of ['off', 'disposed', 'replaced', 'restricted', 'cwd']) {
    const f = fixture(t), waiting = f.call('vm_request', { mode: 'read' })
    await f.invite()
    if (reason === 'off') await f.command('off')
    if (reason === 'disposed') await f.agent.ctx.dispose()
    if (reason === 'replaced') { f.accounts.set(f.agent.id, agentOf(f.agent.id)); await f.agent.ctx.dispose() }
    if (reason === 'restricted') { f.state.restrict = true; await f.view() }
    if (reason === 'cwd') { f.state.cwd = '/elsewhere'; await f.connect({ address: profile.address }) }
    assert.equal((await waiting).outcome, reason === 'cwd' ? 'changed' : 'disconnected', reason)
  }
})

test('并发请求只共享同权限同用途，关闭观察者不会拒绝，取消最后调用才清理', async t => {
  const { agent, core, call, invite, command } = fixture(t)
  const cancel = new AbortController(), peer = new AbortController()
  const first = call('vm_request', { mode: 'read' }, agent, cancel.signal)
  const prompt = await invite(), second = call('vm_connect')
  assert.equal((await call('vm_request', { mode: 'read', reason: '另一用途' })).outcome, 'pending')
  assert.equal((await call('vm_request')).outcome, 'pending')
  const watch = core.rpc('watch', { sessionId: agent.id, after: prompt.id }, signal(), { ...owner, signal: peer.signal })
  peer.abort(); await assert.rejects(watch, /abort/i)
  cancel.abort(); await assert.rejects(first, /abort/i); assert.equal(core.requests.current(agent), prompt)
  assert.equal((await command('bind dev@192.168.56.20:2222')).kind, 'success')
  assert.equal(core.requests.current(agent), prompt)
  assert.equal((await command('check')).kind, 'success'); assert.equal((await second).os, 'Linux')
  assert.equal(core.requests.current(agent), null)
})

test('后台工具与面板共用会话服务，隔离目录和日志，只能按服务标识操作，重启复用参数', async t => {
  const { call, tool, state, connect, run, rpc, view, other } = fixture(t)
  await connect(); await run('enable')
  const start = { action: 'start', name: '预览', command: 'private-test', cwd: 'src' }
  const record = await call('vm_service', start), { id } = record
  assert.equal(record.state, 'running'); assert.equal(state.jobs.length, 1)
  assert.deepEqual(state.jobs[0].input, { command: start.command, cwd: profile.remoteRoot + '/src' })
  assert.deepEqual((await view()).services, [record]); assert.deepEqual((await call('vm_service', { action: 'list' })).services, [record])
  assert.deepEqual(await call('vm_service', { action: 'status', id }), record)
  assert.equal(JSON.stringify(await call('vm_status')).includes('private-test'), false)
  state.jobs[0].frame({ event: 'log', data: Buffer.from('preview ready').toString('base64') })
  const { token } = await view()
  const intent = { id, expectedStartedAt: record.startedAt }
  assert.equal((await run('service', { op: 'logs', ...intent })).service.text, 'preview ready')
  assert.equal((await view()).token, token)
  for (const data of [{ op: 'start', ...intent }, { op: 'restart', ...intent, command: 'foreign' }, { op: 'stop', id: '42' }, { op: 'stop', id }]) {
    assert.equal((await rpc('service', { token, ...data })).ok, false)
  }
  await run('connect', { profile }, other); await run('enable', {}, other)
  await assert.rejects(tool('vm_service', { action: 'logs', id }, other), /本会话/)
  await assert.rejects(run('service', { op: 'stop', ...intent }, other), /本会话/)
  const next = (await run('service', { op: 'restart', ...intent })).service
  assert.equal(next.state, 'running'); assert.notEqual(next.startedAt, record.startedAt)
  for (const op of ['stop', 'restart', 'logs']) await assert.rejects(run('service', { op, ...intent }), /重新确认/)
  assert.equal(state.jobs[1].child.exitCode, null)
  assert.equal(state.jobs[0].child.exitCode, 0); assert.deepEqual(state.jobs[0].input, state.jobs[1].input)
  assert.equal((await call('vm_service', { action: 'logs', id })).text, '')
  state.cwd = '/different'
  await assert.rejects(call('vm_service', { action: 'restart', id }), /工作区/)
  await assert.rejects(call('vm_service', { ...start, name: 'test2' }), /工作区/)
  assert.equal((await run('service', { op: 'stop', id, expectedStartedAt: next.startedAt })).service.state, 'stopped')
  assert.equal(state.jobs[1].child.exitCode, 0); assert.equal(state.jobs.length, 2)
})

test('只读、断开、权限撤销、插件释放和启动中取消会清理托管连接，无 Python 不启动', async t => {
  const args = { action: 'start', name: 'test', command: 'fixture only' }
  for (const action of ['readonly', 'off', 'restricted', 'dispose', 'slowStart', 'noPython']) {
    const f = fixture(t, { [action]: true })
    await f.connect(); await f.run('enable')
    const task = f.call('vm_service', args)
    if (action === 'noPython') { await assert.rejects(task, /Python/); assert.equal(f.state.jobs.length, 0); continue }
    if (action === 'slowStart') {
      const cancelled = assert.rejects(task, /abort|取消|失效/i)
      await new Promise(resolve => setImmediate(resolve))
      await f.run('readonly'); await cancelled
    } else {
      const { id, startedAt } = await task
      if (action === 'restricted') { f.state.restrict = true; await f.view() }
      else if (action === 'dispose') await f.core.dispose()
      else {
        const old = (await f.view()).token
        assert.deepEqual((await f.run(action)).services, [])
        assert.equal((await f.rpc('service', { op: 'logs', id, token: old, expectedStartedAt: startedAt })).ok, false)
      }
    }
    assert.equal(f.state.jobs[0].child.exitCode, 0, action)
  }
})

test('再次检测未找到 Python 时保留旧服务的日志和停止能力，但不重启', async t => {
  const { connect, run, call, state } = fixture(t)
  await connect(); await run('enable')
  const { id } = await call('vm_service', { action: 'start', name: 'original', command: 'test' })
  state.noPython = true
  assert.equal((await run('check')).lastProbe.python3, false)
  await assert.rejects(call('vm_service', { action: 'restart', id }), /Python/)
  assert.equal((await call('vm_service', { action: 'logs', id })).text, '')
  assert.equal((await call('vm_service', { action: 'stop', id })).state, 'stopped')
  assert.equal(state.jobs.length, 1)
})

test('后台运行时收回完全访问无需等待下次工具调用；不误伤同 ID 的其他会话实例', async t => {
  const f = fixture(t)
  await f.connect(); await f.run('enable'); await f.run('linux'); await f.run('terminal')
  await f.call('vm_service', { action: 'start', name: 'sample', command: 'fixture' })
  f.core.restrict({ ...f.agent.session })
  assert.equal(f.state.jobs[0].child.stdin.writableEnded, false)
  f.state.restrict = true
  f.core.restrict(f.agent.session)
  assert.equal(f.core.bridge.current(f.agent), undefined)
  assert.equal(f.state.route.size, 1); assert.equal(f.state.panels.size, 0)
  await new Promise(resolve => setImmediate(resolve))
  assert.equal(f.state.jobs[0].child.exitCode, 0)
  f.state.restrict = false; assert.equal((await f.view()).bound, false)
})

test('服务 SSH 异步断开收回权限、清理同会话服务，保留暂停路由且不自动重启', async t => {
  const { call, tool, state, connect, run, view } = fixture(t)
  await connect(); await run('enable'); await run('terminal'); await run('linux')
  for (const name of ['a', 'b']) await call('vm_service', { action: 'start', name, command: 'fixture only' })
  const token = (await view()).token
  state.jobs[0].disconnect()
  assert.equal((await view()).mode, 'readonly')
  await new Promise(resolve => setImmediate(resolve))
  const status = await view()
  assert.equal(status.lastProbe, null); assert.equal(status.probeFailed, true); assert.notEqual(status.token, token)
  assert.equal(status.native.open, false); assert.equal(status.backend, 'linux'); assert.deepEqual(status.services, [])
  assert.equal(state.jobs[1].child.exitCode, 0); await assert.rejects(tool('vm_service', { action: 'list' }), /验证/)
  await run('check'); await run('enable'); assert.deepEqual((await call('vm_service', { action: 'list' })).services, [])
  assert.equal(state.jobs.length, 2)
})

test('owner-only UI rejects cross-session, fabricated, stale and non-owner operations before SSH', async t => {
  const { agent, other, view, rpc, run, state, tool, command, accounts } = fixture(t)
  const { token } = await view()
  assert.equal((await rpc('overview', {}, agent, { principal: { kind: 'guest' } })).ok, false)
  assert.equal((await rpc('overview', { sessionId: 'not-found' })).ok, false)
  assert.equal((await rpc('connect', { token, profile }, other)).ok, false)
  assert.equal((await rpc('connect', { token, profile, password: 'rejected' })).ok, false)
  assert.equal((await rpc('connect', { token, profile: { ...profile, password: 'rejected' } })).ok, false)
  assert.equal((await rpc('execute', { token, command: 'whoami' })).ok, false)
  assert.equal((await rpc('connect', { profile })).ok, false)
  assert.equal(state.picked, undefined)
  assert.deepEqual((await run('keys')).keys, ['work_key']); assert.equal(state.picked, true)
  assert.equal((await command('ui {"action":"enable"}')).kind, 'error')
  for (const action of ['trust', 'enable', 'authorize', 'generate', 'linux', 'keys']) await assert.rejects(tool('vm_profiles', { action }))
  await run('save', { profile })
  assert.equal((await rpc('connect', { token, profile })).ok, false)
  const next = await view()
  accounts.set('s1', agentOf('s1'))
  assert.equal((await rpc('connect', { profile, token: next.token })).ok, false)
  assert.equal(state.scan, 0); assert.equal(state.calls.length, 0)
})

test('profile CRUD has identical results from the UI and vm_profiles without binding, trusting or dialing', async t => {
  const { view, run, tool, state } = fixture(t)
  const saved = (await run('save', { profile })).saved
  assert.deepEqual((await tool('vm_profiles', { action: 'list' })).profiles, [saved])
  const edit = await tool('vm_profiles', { action: 'save', ...saved, name: 'Updated' })
  assert.deepEqual((await view()).profiles, [edit.profile])
  await run('remove', { id: saved.id })
  assert.deepEqual((await view()).profiles, [])
  const next = await tool('vm_profiles', { action: 'save', ...profile })
  await tool('vm_profiles', { action: 'remove', id: next.profile.id })
  assert.deepEqual((await view()).profiles, [])
  await assert.rejects(run('save', { profile: { address: 'dev@example.com' } }), /私网/)
  await assert.rejects(tool('vm_profiles', { action: 'save', address: 'dev@example.com' }), /私网/)
  assert.equal(state.calls.length, 0); assert.equal((await view()).bound, false)
})

test('从已保存的卡片连接后可以直接开 Linux 终端，助手的 Bash 默认留在本机', async t => {
  const { run, view, state, agent, tool } = fixture(t)
  const { saved } = await run('save', { profile })
  const { profiles } = await view()
  assert.equal(state.scan, 0); assert.equal(state.calls.length, 0)
  const linked = await run('connect', { profile: profiles[0], save: false })
  assert.equal(linked.backend, 'local'); assert.equal(linked.mode, 'readonly')
  assert.deepEqual(linked.profiles, [saved])
  await run('terminal')
  assert.equal(state.panels.get(agent).cwd, saved.remoteRoot)
  assert.equal((await view()).backend, 'local')
  await assert.rejects(tool('vm_exec', { command: 'pwd' }), /只读/)
  await run('enable'); await tool('vm_exec', { command: 'pwd' })
  assert.equal((await view()).backend, 'local'); assert.equal(state.route.size, 0)
})

test('助手按需选 Linux 目录：只接受本会话本人授权，不启动用户终端或切换 Bash，恢复只读后拒绝执行', async t => {
  const { agent, other, rpc, run, view, state, tool, connect } = fixture(t)
  const linked = await connect({ address: profile.address })
  const before = state.calls.length
  assert.equal(linked.mode, 'readonly')
  assert.equal((await rpc('enable', { token: linked.token }, agent, { principal: { kind: 'guest' } })).ok, false)
  assert.equal((await rpc('enable', { token: linked.token }, other)).ok, false)
  await assert.rejects(tool('vm_profiles', { action: 'enable' }))
  await assert.rejects(tool('vm_exec', { command: 'pwd' }), /只读/)
  assert.equal((await view()).mode, 'readonly')
  const granted = await run('enable')
  assert.equal(granted.mode, 'enabled'); assert.equal(granted.backend, 'local')
  assert.equal(state.calls.length, before); assert.equal(state.panels.size, 0)
  assert.equal((await view(other)).bound, false)
  const result = await tool('vm_exec', { command: 'pwd', cwd: '/home/dev/build area' })
  assert.equal(result.exitCode, 0)
  assert.ok(state.calls.at(-1).cmd.startsWith("cd '/home/dev/build area' && exec /bin/bash"))
  assert.equal(state.panels.size, 0); assert.equal(state.route.size, 0)
  const limited = await run('readonly')
  assert.equal(limited.mode, 'readonly'); assert.equal(limited.bound, true); assert.equal(limited.backend, 'local')
  assert.equal((await rpc('enable', { token: linked.token })).ok, false)
  await assert.rejects(tool('vm_exec', { command: 'pwd' }), /只读/)
  assert.equal((await tool('vm_read', { path: '/home/dev/info.txt' })).content, 'file')
})

test('first use: generate on click, verify fingerprint, authorize only on request, then recheck read-only', async t => {
  const { run, view, tool, agent, state, other } = fixture(t, { key: false, trusted: false, authorized: false })
  const initial = await run('connect', { profile, save: true })
  assert.equal(initial.pending.phase, 'key'); assert.equal(state.generated, undefined)
  assert.equal(initial.profiles.length, 1); assert.equal(state.scan, 0)
  const next = await run('generate')
  assert.equal(state.generated.key, DEFAULT_KEY); assert.equal(next.pending.phase, 'trust')
  assert.equal(next.pending.fingerprint, fingerprint); assert.equal(next.pending.keyFingerprint, clientFingerprint)
  assert.equal(JSON.stringify(next).includes(publicKey), false)
  await assert.rejects(run('authorize')); await assert.rejects(run('trust', { fingerprint: 'other' }))
  assert.equal(state.trusted, false); assert.equal(state.calls.length, 0)
  const auth = await run('trust', { fingerprint })
  assert.equal(auth.pending.phase, 'authorize'); assert.equal(auth.bound, false); assert.equal(state.panels.size, 0)
  state.badKey = true
  await assert.rejects(run('authorize'), /不匹配/); assert.equal(state.panels.size, 0)
  state.badKey = false
  const text = (await run('instructions')).instructions
  assert.ok(text.includes('ssh-keygen -lf')); assert.ok(text.includes(fingerprint)); assert.ok(text.includes('authorized_keys'))
  await run('authorize')
  assert.ok(state.panels.get(agent).authorize.includes('no-agent-forwarding'))
  await assert.rejects(run('retry'), /终端/)
  await run('close'); state.authorized = true
  const linked = await run('retry')
  assert.equal(linked.mode, 'readonly'); assert.equal(linked.pending, null); assert.equal(linked.lastProbe.home, '/home/dev')
  assert.equal((await view(other)).bound, false)
  await assert.rejects(tool('vm_exec', { command: 'ls' }), /只读/)
  await run('terminal'); assert.equal(state.panels.get(agent).cwd, profile.remoteRoot)
  assert.equal(state.panels.get(agent).authorize, undefined)
  assert.equal((await tool('vm_status')).nativeTerminal, true)
  await run('off'); assert.equal(state.panels.size, 0); assert.equal((await view()).bound, false)
})

test('a changed host key or a missing custom key cannot silently proceed', async t => {
  const { connect, run, state } = fixture(t, { trusted: false })
  await connect(); state.fingerprint = 'another'
  await assert.rejects(run('trust', { fingerprint }), /变化/)
  assert.equal(state.calls.length, 0); assert.equal(state.trusted, false)
  await run('off'); state.key = false
  await connect({ ...profile, key: 'other_key' }); await assert.rejects(run('generate'))
  assert.equal(state.generated, undefined)
})

test('a generated key survives network failure and retry does not regenerate it', async t => {
  const { connect, run, state, view } = fixture(t, { key: false, networkDown: true })
  await connect(); await assert.rejects(run('generate'), /无法到达/)
  assert.equal((await view()).pending.phase, 'retry')
  const first = state.generated
  await assert.rejects(run('generate')); state.networkDown = false
  assert.equal((await run('retry')).mode, 'readonly'); assert.equal(state.generated, first)
})

test('首次连接失败不泄漏内部异常；复检失败和未检测分开显示，重试成功后清除失败标志', async t => {
  const { core, connect, state, run, view, tool } = fixture(t)
  const scan = core.pairing.scan
  core.pairing.scan = async () => { throw new TypeError("Cannot read properties of undefined (reading 'matchAll')") }
  await assert.rejects(connect(), { message: '本机未能完成操作，请刷新状态后重试。' })
  assert.equal((await view()).pending.phase, 'retry')
  core.pairing.scan = scan
  assert.equal((await run('retry')).probeFailed, false)
  state.failures = true
  await assert.rejects(run('check'), /主机密钥/)
  assert.equal((await view()).probeFailed, true)
  assert.equal((await tool('vm_status')).probeFailed, true)
  assert.equal((await run('readonly')).probeFailed, true)
  state.failures = false
  assert.equal((await run('check')).probeFailed, false)
})

test('Linux Bash routes only after confirmation; failed checks revoke privileges but never rerun locally', async t => {
  const { agent, other, connect, tool, run, state, view, command } = fixture(t)
  const initial = await connect()
  assert.equal(initial.backend, 'local'); assert.equal(initial.mapping.remoteRoot, profile.remoteRoot)
  assert.equal((await tool('vm_read', { path: 'src/a.js' })).path, '/home/dev/my project/src/a.js')
  await assert.rejects(tool('vm_read', { path: '../secret' }))
  await assert.rejects(run('linux'), /授权/)
  await run('enable'); state.badPath = true; await assert.rejects(run('linux'), /目录/); state.badPath = false
  assert.equal(state.route.size, 0)
  assert.equal((await run('linux')).backend, 'linux'); assert.equal((await view(other)).backend, 'local')
  const route = state.route.get(agent)
  await assert.rejects(async () => route.run({ command: 'pwd' }, { agent: other, signal: signal() }))
  await route.run({ command: 'pwd', cwd: profile.remoteRoot }, { agent, signal: signal() })
  assert.ok(state.calls.at(-1).cmd.startsWith("cd '/home/dev/my project' && exec /bin/bash"))
  await run('terminal'); state.failures = true
  await assert.rejects(tool('vm_connect'), /主机密钥/)
  const paused = await view()
  assert.equal(paused.mode, 'readonly'); assert.equal(paused.lastProbe, null); assert.equal(paused.backend, 'linux')
  assert.equal(paused.native.open, false); assert.equal(state.route.size, 1)
  await assert.rejects(async () => route.run({ command: 'pwd' }, { agent, signal: signal() }))
  state.failures = false; assert.equal((await command('check')).kind, 'success')
  assert.equal((await command('enable')).kind, 'success'); assert.equal((await view()).mode, 'enabled')
  assert.equal((await command('readonly')).kind, 'success'); assert.equal(state.route.size, 0)
  await run('enable'); await run('linux'); await run('local'); assert.equal(state.route.size, 0)
  assert.equal((await command('off')).kind, 'success'); assert.equal((await view()).bound, false)
})

test('a transport failure invalidates the verified status and locks Linux Bash without local fallback', async t => {
  const { state, run, view, agent, connect } = fixture(t)
  await connect(); await run('enable'); await run('linux'); await run('terminal')
  const route = state.route.get(agent)
  const exec = () => route.run({ command: 'pwd', cwd: profile.remoteRoot }, { agent, signal: signal() })
  state.failures = true
  await assert.rejects(exec(), /暂停/)
  const snapshot = await view()
  assert.equal(snapshot.mode, 'readonly'); assert.equal(snapshot.lastProbe, null)
  assert.equal(snapshot.probeFailed, true)
  assert.equal(snapshot.native.open, false); assert.equal(snapshot.backend, 'linux')
  state.failures = false; await run('check'); await run('enable'); assert.equal((await exec()).stdout, 'ok')
})

test('no mapping defaults to Linux home; a saved mapping cannot silently follow a different local workspace', async t => {
  const { connect, run, state, view, tool } = fixture(t)
  assert.deepEqual((await connect({ address: profile.address })).mapping, { localRoot: '/project', remoteRoot: '/home/dev' })
  await run('enable'); await run('linux'); await run('off')
  await connect(); await run('enable'); state.cwd = '/another'
  assert.equal((await view()).mapping, null)
  await assert.rejects(run('linux'), /工作区/); await assert.rejects(run('terminal'), /工作区/)
  await assert.rejects(tool('vm_read', { path: 'relative' }), /工作区/)
})

test('policy loss returns a redacted view, permits explicit local recovery and closes capabilities', async t => {
  const { connect, run, state, tool, agent, command, core, view } = fixture(t)
  await connect(); await run('enable'); await run('terminal'); await run('linux')
  state.restrict = true
  await assert.rejects(tool('vm_status'), /完全访问/)
  assert.equal(state.panels.size, 0); assert.equal(state.route.size, 1)
  const restricted = await view()
  assert.deepEqual(Object.keys(restricted).sort(), ['backend', 'restricted', 'token'])
  assert.equal(restricted.backend, 'linux'); assert.match(restricted.restricted, /完全访问/)
  assert.equal((await run('local')).backend, 'local')
  assert.equal((await command('off')).kind, 'success'); assert.equal(state.route.size, 0)
  state.restrict = false; state.foreign = { id: 'another' }; await assert.rejects(connect(), /本机工作区/)
  state.foreign = undefined; await connect(); await run('enable'); await run('terminal'); await run('linux')
  await agent.ctx.dispose(); assert.equal(state.panels.size, 0); assert.equal(state.route.size, 0)
  assert.equal(core.bridge.current(agent), undefined)
})

test('解除绑定后即使权限已恢复，也需明确切回本机再连接，不提示重新检测旧连接', async t => {
  const { connect, run, state, view } = fixture(t)
  await connect(); await run('enable'); await run('linux')
  state.restrict = true; assert.ok((await view()).restricted)
  state.restrict = false
  const detached = await view()
  assert.equal(detached.bound, false); assert.equal(detached.backend, 'linux')
  await assert.rejects(run('check'), /尚未连接/); await assert.rejects(connect(), /切回本机/)
  assert.equal((await run('local')).backend, 'local')
  assert.equal((await connect()).mode, 'readonly')
  const client = await readFile(new URL('../client.js', import.meta.url), 'utf8')
  assert.match(client, /if \(status.backend === 'linux'\) return stack\(note\(t\('unbound'\).*t\('restore'\)/)
})

test('an overlapping CLI disconnect aborts an in-flight pairing and no later continuation rebinds it', async t => {
  const { promise, resolve } = Promise.withResolvers()
  const { state, rpc, view, command } = fixture(t, { wait: promise })
  const { token } = await view()
  const pending = rpc('connect', { token, profile })
  await new Promise(r => setImmediate(r))
  assert.equal(state.scan, 1)
  assert.equal((await rpc('connect', { token, profile })).ok, false)
  assert.equal((await command('off')).kind, 'success'); resolve()
  assert.equal((await pending).ok, false); assert.equal((await view()).bound, false); assert.equal(state.calls.length, 0)
})

test('DSH Cordis: host channel, command, owner RPC and tool share one instance and release registrations', { skip: !process.env.DSH_INSTALL_DIR }, async () => {
  const resolve = createRequire(process.env.DSH_INSTALL_DIR + '/package.json').resolve
  const { Context } = await import(resolve('@deepseek-ai/cordis'))
  const { ToolsService } = await import(resolve('@deepseek-ai/dsh-tools'))
  const { CommandRuntime, parseCommand } = await import(resolve('@deepseek-ai/dsh-commands'))
  const { ConnectionAuthentication, HostConnectionService } = await import(resolve('@deepseek-ai/dsh-client-connection'))
  const ctx = new Context()
  const agent = { id: 'session', ctx, session: { id: 'session' } }
  const calls = new Map()
  ctx.provide('systemPrompt', { tools: () => () => {} })
  ctx.provide('sandboxPolicy', { resolve: () => ({ mode: 'danger-full-access' }) })
  ctx.provide('workingDirectory', { get: () => '/project', host: () => undefined })
  ctx.provide('agents', { get: id => id === agent.session.id ? agent : undefined })
  ctx.provide('storageDomain', { open: async () => ({ table: () => new Map(), close: async () => {} }) })
  ctx.provide('webServer', { register(route) {
    calls.set(route.path, route)
    return () => { calls.delete(route.path) }
  } })
  new ConnectionAuthentication(ctx)
  new HostConnectionService(ctx, [])
  new ToolsService(ctx); new CommandRuntime(ctx)
  try {
    for (const key of inject) assert.ok(ctx.get(key), key)
    apply(ctx)
    // Cordis mounts dynamic connection/webServer injections on the next turn.
    await new Promise(resolve => setImmediate(resolve))
    const route = calls.get(channel)
    assert.equal(route.auth, 'required')
    // Real DSH envelope parsing, response serialization and Peer admission at the
    // plugin boundary, but an in-memory carrier: no port opened or token used.
    const rpc = async (payload, method = 'manage') => {
      const rpcId = randomUUID()
      const request = Object.assign(Readable.from([Buffer.from(JSON.stringify({
        type: 'client-request', method, rpcId, payload,
      }))]), { url: channel + '/' + method, method: 'POST', headers: { 'content-type': 'application/json' } })
      const chunks = []
      const response = Object.assign(new EventEmitter(), {
        writeHead(status) { this.statusCode = status }, write(chunk) { chunks.push(chunk); return true }, end() { this.writableEnded = true },
      })
      await route.handler(request, response, ctx.connection.browserPeer)
      assert.equal(response.statusCode, 200)
      const data = JSON.parse(Buffer.concat(chunks).toString())
      assert.equal(data.rpcId, rpcId)
      return data.result
    }
    const invoke = line => ctx.commands.find(agent, 'fusionvm').handler({ ...parseCommand(line), agent, signal: signal() })
    assert.equal((await rpc({}, 'automation')).value.selected, '')
    assert.equal((await invoke('/fusionvm bind dev@192.168.56.20:2222')).kind, 'success')
    const result = await rpc({ sessionId: 'session', action: 'overview' })
    assert.equal(result.ok, true, result.error?.message); assert.equal(result.value.profile.address, profile.address)
    assert.equal((await rpc({ sessionId: 'session', action: 'off', token: result.value.token })).ok, true)
    assert.equal((await ctx.tools.getRegistration('vm_status').execute({ request: 'none' }, { agent, signal: signal() })).bound, false)
    const profiles = ctx.tools.getRegistration('vm_profiles')
    await assert.rejects(profiles.execute({ action: 'enable' }, { agent, signal: signal() }), /可选/)
    await assert.rejects(profiles.execute({ action: 'save', password: 'no' }, { agent, signal: signal() }), /参数/)
    const watch = rpc({ sessionId: 'session', after: '' }, 'watch')
    const pending = ctx.tools.getRegistration('vm_status').execute({}, { agent, signal: AbortSignal.timeout(3000) })
    const prompt = (await watch).value.request
    assert.equal(prompt.mode, 'read')
    const declined = await rpc({ sessionId: 'session', id: prompt.id }, 'decline')
    assert.equal(declined.value.cancelled, true); assert.equal((await pending).outcome, 'declined')
    assert.equal((await invoke('/fusionvm bind dev@192.168.56.20:2222')).kind, 'success')
    ctx.emit('session/event', agent.session, { type: 'sandbox/mode', data: { mode: 'workspace-write' } })
    assert.equal((await rpc({ sessionId: 'session', action: 'status' })).value.bound, false)
  } finally { await ctx.fiber.dispose() }
  assert.equal(calls.size, 0)
})

test('browser bundle uses only host React, matched RPC, complete translations and theme token colors', async () => {
  const read = name => readFile(new URL('../' + name, import.meta.url), 'utf8')
  const host = JSON.parse(await read('package.json')), client = await read('client.js')
  assert.equal(host.version, '0.5.0'); assert.equal(host.exports['./client'], './client.js')
  assert.ok(client.includes(`id: '${host.name}'`)); assert.ok(client.includes(`const channel = '${channel}'`))
  assert.ok(client.includes("if (name === 'fusionvm')"))
  assert.ok(client.includes("field('host', 'host', '172.16.105.2',"))
  assert.deepEqual(Array.from(client.matchAll(/require\('([^']+)'\)/g), match => match[1]), ['react'])
  assert.match(client, /conversation\.composer\.dock/); assert.match(client, /useDocumentPortal\(\)/)
  assert.ok(client.includes(`name: configSlot, key: '${host.name}'`))
  assert.match(client, /configSlot = 'plugins\.bundle\.config'/)
  const [dock, policy] = client.split('function createAutomation(ctx)')
  assert.doesNotMatch(dock, /rpc\.call\(channel, 'automation'|t\('autoEnable'\)/)
  assert.match(policy, /if \(view !== 'page'\) return null/)
  assert.match(policy, /revision: saved.revision, profile: change/)
  assert.match(policy, /busy \|\| !profile/)
  assert.doesNotMatch(client, /innerHTML|dangerouslySetInnerHTML|\.appendChild|remote\.commands|localStorage|#[a-f\d]{3,8}\b|\brgba?\(/i)
  const keys = lang => new Set([...client.split(`const ${lang} = {`)[1].split('\n    }')[0].matchAll(/(?:^|,|\n)\s*(\w+): '/g)].map(m => m[1]))
  assert.deepEqual(keys('en'), keys('zh')); assert.ok(keys('zh').size >= 65)
  for (const lang of ['zh', 'en']) {
    const { meta } = JSON.parse(await read(`locale/${lang}.json`))
    const labels = client.split(`const ${lang} = {`)[1].split('\n    }')[0]
    assert.equal(labels.match(/panelTitle: '([^']+)'/)?.[1], meta.title)
  }
  for (const match of client.matchAll(/\bt\('([\w]+)'\)/g)) assert.ok(keys('zh').has(match[1]), `missing ${match[1]}`)
})

async function draftHelpers() {
  const client = await readFile(new URL('../client.js', import.meta.url), 'utf8')
  const source = client.slice(client.indexOf('const formOf ='), client.indexOf('function Confirm('))
  return runInNewContext(`${source}\n;({ formOf, draftProfile, resumeDraft })`, {}, { timeout: 500 })
}

test('新建连接 IP 留空、端口默认 22，支持填写本机转发地址，编辑时保留已有地址', async () => {
  const { formOf, draftProfile } = await draftHelpers()
  for (const draft of [formOf(), formOf(null)]) {
    assert.equal(draft.host, '')
    assert.equal(draft.port, '22')
    assert.equal(draft.user, '')
    assert.equal(draftProfile({ ...draft, user: 'dev', host: '127.0.0.1' }, {}).address, 'dev@127.0.0.1:22')
  }
  assert.equal(draftProfile(formOf(profile), {}).address, profile.address)
})

test('未命名档案编辑时沿用地址，更新地址不残留旧标题或改动自定义名称', async t => {
  const { run, view } = fixture(t), { formOf, draftProfile } = await draftHelpers()
  const { saved } = await run('save', { profile: { ...profile, name: '' } })
  const status = await view(), draft = formOf(saved)
  assert.equal(draft.name, ''); assert.equal(saved.name, profile.address)
  assert.deepEqual({ ...draftProfile(draft, status) }, saved)
  const edited = draftProfile({ ...draft, host: '192.168.56.21', port: '00022' }, status)
  const updated = (await run('save', { profile: edited })).saved
  assert.equal(updated.address, 'dev@192.168.56.21:22'); assert.equal(updated.name, updated.address)
  const custom = formOf({ ...saved, name: 'Build' })
  assert.equal(draftProfile({ ...custom, host: '192.168.56.21' }, status).name, 'Build')
})

test('临时连接从配对返回与刷新时保留不保存选择，重新新建才恢复默认值', async t => {
  const { run, view } = fixture(t, { trusted: false }), { formOf, draftProfile, resumeDraft } = await draftHelpers()
  const draft = { ...formOf(), host: '192.168.56.20', user: 'dev', remember: false }
  const request = draftProfile(draft, await view())
  assert.equal(Object.hasOwn(request, 'remember'), false)
  const { pending } = await run('connect', { profile: request, save: draft.remember })
  const resumed = resumeDraft(pending.profile, draft)
  assert.equal(resumed.remember, false); assert.equal(resumed.host, draft.host)
  assert.equal(resumeDraft((await view()).pending.profile, resumed).remember, false)
  assert.equal(resumeDraft(pending.profile, null).remember, false)
  await run('off'); assert.deepEqual((await view()).profiles, [])
  assert.equal(formOf().remember, true)
  const existing = { ...profile, id: 'existing' }
  assert.equal(resumeDraft(existing, { ...formOf(existing), remember: false }).remember, false)
  assert.equal(formOf(existing).remember, true)
})

async function readAccessState() {
  const client = await readFile(new URL('../client.js', import.meta.url), 'utf8')
  const source = client.slice(client.indexOf('function accessState('), client.indexOf('function Connected('))
  return runInNewContext(`${source}\naccessState`, {}, { timeout: 500 })
}

test('助手授权不依赖可选的默认 Bash 映射；未检测、显式映射失效或忙碌时不能授予权限', async () => {
  const state = await readAccessState()
  const local = { bound: true, backend: 'local', mode: 'readonly', lastProbe: null, mapping: null }
  assert.equal(state(local).warning, 'checkFirst'); assert.equal(state(local).canEnable, false)
  assert.equal(state({ ...local, probeFailed: true }).warning, 'checkFirst')
  assert.equal(state({ ...local, backend: 'linux' }).warning, 'paused')
  const independent = { ...local, lastProbe: {} }
  assert.equal(state(independent).canEnable, true)
  assert.equal(state({ ...independent, mode: 'enabled' }).canRoute, false)
  assert.equal(state({ ...independent, profile }).warning, 'noMap')
  assert.equal(state({ ...independent, profile }).canEnable, false)
  const ready = { ...independent, profile, mapping: {} }
  assert.equal(state(ready).warning, ''); assert.equal(state(ready).canEnable, true)
  assert.equal(state(ready).canRoute, false)
  for (const change of [{ busy: true }, { restricted: 'restricted' }, { bound: false }, { mode: 'unknown' }]) {
    assert.equal(state({ ...ready, ...change }).canEnable, false)
  }
  const enabled = { ...ready, mode: 'enabled' }
  assert.equal(state(enabled).canEnable, false); assert.equal(state(enabled).canRoute, true)
  assert.equal(state({ ...enabled, busy: true }).canRoute, false)
})

test('Linux Bash 暂停后区分重新检测与重新授权；切回本机可单独恢复，不会自动重授权', async t => {
  const { connect, state, run, view } = fixture(t), access = await readAccessState()
  await connect(); await run('enable'); const routed = await run('linux')
  assert.equal(access(routed).paused, false); assert.equal(access(routed).canRoute, false)
  state.failures = true; await assert.rejects(run('check'))
  const failed = access(await view())
  assert.equal(failed.warning, 'paused'); assert.equal(failed.paused, true); assert.equal(failed.canEnable, false)
  state.failures = false; const checked = await run('check')
  assert.equal(checked.mode, 'readonly'); assert.equal(checked.backend, 'linux')
  assert.equal(access(checked).warning, 'resume'); assert.equal(access(checked).canEnable, true)
  const resumed = await run('enable')
  assert.equal(resumed.backend, 'linux'); assert.equal(access(resumed).paused, false)
  state.cwd = '/elsewhere'; const stale = access(await view())
  assert.equal(stale.warning, 'noMap'); assert.equal(stale.ready, false); assert.equal(stale.paused, true)
  const back = await run('local'); assert.equal(back.mode, 'enabled'); assert.equal(back.backend, 'local')
  assert.equal((await run('readonly')).mode, 'readonly')
})

test('选择卡片不连接，过期档案、工作区变化及忙碌状态不会直接提交', async () => {
  const client = await readFile(new URL('../client.js', import.meta.url), 'utf8')
  const source = client.slice(client.indexOf('const differentWorkspace ='), client.indexOf('function Saved('))
  const choice = runInNewContext(`${source}\nsavedChoice`, {}, { timeout: 500 })
  const status = { workspace: profile.localRoot }, first = { ...profile, id: 'one' }, second = { ...profile, id: 'two', name: 'Other' }
  const select = (id, overrides = {}, items = [first, second]) => choice(items, id, { ...status, ...overrides })
  assert.equal(select('two').selected, second)
  assert.equal(select('two').canConnect, true)
  assert.equal(select('two', {}, [first]).canConnect, false)
  assert.equal(select('one', { profileError: 'offline' }).canConnect, false)
  assert.equal(select('one', { busy: true }).canConnect, false)
  assert.equal(select('one', { workspace: '/another' }).moved, true)
  assert.equal(select('one', { workspace: '/another' }).canConnect, false)
  const unmapped = { ...second, localRoot: '', remoteRoot: '' }
  assert.equal(select('two', { workspace: '/another' }, [unmapped]).canConnect, true)
  const cards = client.slice(client.indexOf('function Saved('), client.indexOf('function Form('))
  assert.match(cards, /role: 'radiogroup'/); assert.match(cards, /type: 'radio'/)
  assert.match(cards, /onChange: \(\) => choose\(p\)/)
  assert.match(cards, /if \(canConnect\) void act\('connect', \{ profile: selected, save: false \}\)/)
  assert.doesNotMatch(cards, /h\('select'|act\('remove'|act\('save'/)
})

test('管理入口与删除确认分开', async () => {
  const client = await readFile(new URL('../client.js', import.meta.url), 'utf8')
  const editor = client.slice(client.indexOf('function Form('), client.indexOf('function Pair('))
  assert.match(editor, /if \(draft.id && !old\) return/)
  assert.match(editor, /const save = draft.remember && dirty/)
  assert.match(client, /update\(resumeDraft\(profile, draftRef.current\)\)/)
  assert.match(editor, /if \(deleting && old\) return h\(Confirm/)
  assert.match(editor, /submit: \(\) => act\('remove', \{ id: old.id \}\)/)
  assert.match(editor, /setDeleting\(true\)/); assert.match(editor, /t\('dismiss'\), cancel/)
})

test('权限卡先显示完整说明，只有手动点击红色按钮才直接授权', async () => {
  const client = await readFile(new URL('../client.js', import.meta.url), 'utf8')
  const start = client.indexOf("className: 'fv-access'")
  const grant = client.slice(start, client.indexOf("h('details'", start))
  assert.match(client, /grantHelp: '仅限本会话。.*任意 Linux 命令、写入文件、使用独立终端和管理后台服务，范围不限于工作目录。工具结果会进入对话，包括助手读取的服务日志。'/)
  assert.match(client, /grantHelp: 'In this session only,.*not limited to the working folder.*service logs/)
  assert.match(client, /\.fv-grant-help\{color:var\(--fv-ink\)/)
  assert.match(client, /\.fv-grant[^{]*\{[^}]*var\(--dsw-alias-state-error-primary\)/)
  assert.match(client, /enable: '授权助手使用虚拟机'/)
  assert.match(grant, /id: grantHelpId, className: 'fv-grant-help'.*t\('grantHelp'\)[\s\S]*button\(t\('enable'\)/)
  assert.match(grant, /button\(t\('enable'\), \(\) => \{ if \(canEnable && !busy\) void act\('enable'\) \}, 'fv-primary fv-grant', busy \|\| !canEnable/)
  assert.match(grant, /'aria-describedby': ready \? grantDescription/)
  assert.ok(client.includes('resuming ? `${grantHelpId} ${resumeId}` : grantHelpId'))
  assert.equal(client.match(/act\('enable'\)/g)?.length, 1)
  assert.doesNotMatch(client, /grantConfirm|enableAsk|setAsk\('enable'\)|ask === 'enable'/)
  assert.doesNotMatch(grant, /autoFocus|act\('(?!enable')/)
})

test('授权优先于终端和高级设置；恢复只读、切换和断开仍需确认，暂停时可直接切回本机', async () => {
  const client = await readFile(new URL('../client.js', import.meta.url), 'utf8')
  const connected = client.slice(client.indexOf('function Connected('), client.indexOf('function Dialog('))
  const start = connected.indexOf("className: 'fv-access'"), fold = connected.indexOf("h('details'"), manual = connected.indexOf('row(s.native.open')
  assert.ok(start > 0 && fold > start && manual > fold)
  const grant = connected.slice(start, fold), advanced = connected.slice(fold, manual)
  assert.match(grant, /setAsk\('readonly'\)/); assert.match(grant, /primary\(t\('chat'\)\), dismiss/)
  assert.doesNotMatch(grant, /t\('(?:route|backend|terminal|local|linux)'\)/)
  assert.match(connected, /\[advanced, setAdvanced\] = useState\(false\)/)
  assert.match(advanced, /open: advanced/); assert.match(advanced, /t\('advanced'\)/)
  assert.match(advanced, /t\('backend'\)/); assert.match(advanced, /setAsk\('linux'\)/)
  assert.match(advanced, /!warning && note\(t\(linux \? 'linuxHelp' : 'localHelp'\)/)
  assert.match(advanced, /!enabled && !linux && note\(t\('needEnable'\)\)/)
  assert.match(connected, /t\('current'\)\), code\(s.mapping.localRoot\)/)
  assert.match(connected, /t\('remoteFolder'\)\), code\(s.mapping.remoteRoot\)/)
  assert.match(connected, /const resuming = warning === 'resume'/)
  assert.match(grant, /resuming && paths[\s\S]*t\('grantHelp'\)/)
  assert.match(connected, /ask === 'linux' \? paths : null/)
  assert.match(connected.slice(0, start), /paused && restore/)
  assert.match(connected, /setAsk\('off'\)/)
  assert.match(connected, /if \(!blocked && !busy\) void act\(ask\)/)
  assert.doesNotMatch(connected, /act\('(?:linux|off|readonly)'\)/)
})

test('底栏按钮只渲染图标和状态点，保留键盘、悬停、读屏及面板的完整状态', async () => {
  const client = await readFile(new URL('../client.js', import.meta.url), 'utf8')
  const trigger = client.slice(client.indexOf('const label = [t(\'title\')'), client.indexOf('open && h(Portal'))
  assert.match(trigger, /button\(h\(React.Fragment, null, icon\('vm', 16\), dot\(phase\)\),/)
  assert.doesNotMatch(trigger, /h\('span', null, label\)/)
  assert.match(trigger, /t\('linuxBash'\), t\(phase\)/)
  assert.match(trigger, /title: label, 'aria-label': label, 'aria-haspopup': 'dialog', 'aria-expanded': open/)
  assert.match(client, /controls\(h\('span', \{ className: 'fv-pill' \}, dot\(phase\), t\(phase\)\)/)
  assert.match(client, /\.fvm-trigger\{[^}]*color:var\(--dsw-alias-label-tertiary,inherit\)/)
  assert.match(client, /stroke: 'currentColor'/); assert.match(client, /\.fvm-trigger:focus-visible/)
  assert.doesNotMatch(client, /\.fvm-trigger>span:last-child/)
})

test('底栏和面板共用状态判定：检测、待配对、失败、重新验证、暂停和离线', async () => {
  const client = await readFile(new URL('../client.js', import.meta.url), 'utf8')
  // Evaluate only the stateless classifier, not the client factory or any view.
  const source = client.slice(client.indexOf('function phaseOf('), client.indexOf('const dot ='))
  const phase = runInNewContext(`(${source})`, {}, { timeout: 500 })
  const retry = { pending: { phase: 'retry' } }
  const linux = { backend: 'linux', lastProbe: {}, mode: 'enabled', mapping: {} }
  assert.equal(phase(null, '', true), 'idle')
  assert.equal(phase({ bound: true }, '', true), 'unverified')
  assert.equal(phase({ bound: true, probeFailed: true }, '', true), 'checkFailed')
  const local = { bound: true, backend: 'local', mode: 'readonly', lastProbe: {}, mapping: null }
  assert.equal(phase({ ...local, profile }, '', true), 'blocked')
  assert.equal(phase({ ...local, profile: { ...profile, remoteRoot: '', localRoot: '' } }, '', true), 'verified')
  assert.equal(phase({ ...local, profile, lastProbe: null, probeFailed: true }, '', true), 'checkFailed')
  assert.equal(phase({ backend: 'linux', bound: false }, '', true), 'blocked')
  for (const step of ['trust', 'key', 'authorize']) assert.equal(phase({ pending: { phase: step } }, '', true), 'waiting')
  assert.equal(phase(retry, '', true), 'checkFailed')
  assert.equal(phase(retry, 'retry', true), 'verifying')
  assert.equal(phase(linux, '', true), 'verified')
  assert.equal(phase({ ...linux, lastProbe: null }, '', true), 'blocked')
  assert.equal(phase(linux, 'check', false), 'unavailable')
})
