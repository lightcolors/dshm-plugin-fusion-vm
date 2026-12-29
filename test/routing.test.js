import test from 'node:test'
import assert from 'node:assert/strict'
import { createRequire } from 'node:module'
import { LinuxRouting, mapDirectory } from '../src/routing.js'

const mapping = { localRoot: '/host/项目', remoteRoot: '/home/dev/my project' }
const command = { description: '检查目录', command: 'pwd' }
const ok = { exitCode: 0, stdout: 'Linux\n', stderr: '', truncated: false }
const core = { skip: !process.env.DSH_INSTALL_DIR }

test('映射相对路径、两端绝对路径与空格；根目录允许一个尾斜杠', () => {
  const { localRoot, remoteRoot } = mapping
  for (const dir of [undefined, '.', './', localRoot, remoteRoot, `${localRoot}/`]) {
    assert.equal(mapDirectory(mapping, dir), remoteRoot)
  }
  for (const dir of ['src/a b', 'src/./a b', 'tmp/../src/a b', `${localRoot}/src/a b`, `${remoteRoot}/src/a b`]) {
    assert.equal(mapDirectory({ localRoot: `${localRoot}/`, remoteRoot: `${remoteRoot}/` }, dir), `${remoteRoot}/src/a b`)
  }
  assert.equal(mapDirectory({ localRoot, remoteRoot: localRoot }, `${localRoot}/lib`), `${localRoot}/lib`)
})

test('拒绝无效映射、其他根、歧义、越界再进入、控制字符和超长路径', () => {
  for (const value of [undefined, null, 0, '', '/', '.', 'path', '/tmp/../dir', '/tmp//dir', '/dir//', '/dir/.', '/a\0b', '/\ud800', '/\n', '/路'.repeat(1025)]) {
    for (const key of ['localRoot', 'remoteRoot']) assert.throws(() => mapDirectory({ ...mapping, [key]: value }))
  }
  for (const dir of [null, false, [], '', '\t', 'a\0b', '\ud800', 'a\nb', 'a\u202eb', 'a\u2028b', '/root', '/host/项目2', '../项目/src', 'a/../../b',
    '/host/项目/../项目', '/tmp/../host/项目', '/home/dev/my project/../out', 'C:\\foo', '..\\bin', '路'.repeat(1360)]) {
    assert.throws(() => mapDirectory(mapping, dir), undefined, JSON.stringify(dir))
  }
  assert.throws(() => mapDirectory({ localRoot: '/a', remoteRoot: '/a/b' }, '/a/b/c'), /相对路径/)
})

// Only tool implementations, host inventory, projections and directory are fake.
// Exercise the product's installed registry, scoped lookups, host policy and dispatch.
async function runtime(t, style = 'switch') {
  const resolve = createRequire(process.env.DSH_INSTALL_DIR + '/package.json').resolve
  const { Context } = await import(resolve('@deepseek-ai/cordis'))
  const { ToolsService, assertObjectJsonSchema, validateJsonSchemaValue } = await import(resolve('@deepseek-ai/dsh-tools'))
  const { ToolStep } = await import(resolve('@deepseek-ai/dsh-tools/pipeline'))
  const { createScope } = await import(resolve('@deepseek-ai/dsh-scope'))
  const { NativeToolRegistry } = await import(resolve('@deepseek-ai/dsh-tool-registry-native'))
  const { apply: applyHostPolicy } = await import(resolve('@deepseek-ai/dsh-exec-host-policy'))
  const ctx = new Context()
  t.after(() => ctx.fiber.dispose())
  ctx.provide('systemPrompt', { tools: () => () => {}, context() {}, getContextOrder: () => 0 })
  ctx.provide('workingDirectory', { get: session => session.dir ?? mapping.localRoot, host: session => session.host })
  ctx.provide('sandboxPolicy', { resolve: ({ session }) => ({ mode: session.mode ?? 'danger-full-access' }) })
  ctx.provide('execHosts', { list: () => [{ handle: 'other', displayName: 'Other' }], define: () => () => { throw new Error('不可触及实际主机') } })
  ctx.provide('sessionProjections', { register: ({ init }) => ({ stateOf: s => s.projection ?? init() }) })
  new ToolsService(ctx)
  const { tools } = ctx
  tools.setRoot(new NativeToolRegistry())
  const local = [], remote = []
  for (const name of ['bash', 'read', 'vm_exec']) tools.register({
    name, host: name === 'vm_exec' ? 'independent' : 'bound', description: name,
    parameters: { type: 'object', properties: {}, additionalProperties: true },
    output: { schema: { type: 'object', additionalProperties: true }, render: () => [{ type: 'text', text: name }] },
    async execute(args, exec) { local.push({ name, agent: exec.agent, args }); return { local: name } },
  })
  await applyHostPolicy(ctx, { style, localAlias: 'local', separator: '_', parameter: 'host' })
  function scope(parent, session = {}) {
    const agent = { session, id: 'same-id' }
    const owner = createScope(ctx, agent, { parent })
    agent.ctx = owner.ctx
    return { agent, close: owner.dispose }
  }
  const { agent, close } = scope()
  const run = async (args, exec) => { remote.push({ args, exec }); return ok }
  const call = async (args = command, owner = agent, toolStep, name = 'bash', signal = new AbortController().signal) => {
    const calls = [{ id: 'call', type: 'toolCall', name, arguments: args }]
    const batch = await tools.execute({ agent: owner, calls, toolStep, signal })
    return batch.results[0].result
  }
  const router = new LinuxRouting(ctx)
  return { ctx, tools, router, local, remote, run, scope, agent, close, call, capture: () => ToolStep.capture(tools, agent),
    assertObjectJsonSchema, validateJsonSchemaValue }
}

test('DSH 原生管线只替换指定 Agent 的 bash；子作用域、同 ID 会话、文件工具不变', core, async t => {
  const { tools, router, local, remote, run, scope, agent, call, capture, assertObjectJsonSchema, validateJsonSchemaValue } = await runtime(t)
  const peer = scope(undefined, agent.session).agent, child = scope(agent).agent
  const original = tools.get('bash', agent), global = tools.get('bash'), before = capture()
  const read = tools.get('read', agent)
  assert.equal(original.origin, tools.getRegistration('bash', agent))
  const config = { ...mapping }
  await router.enable(agent, config, run)
  config.remoteRoot = '/different'
  assert.equal(router.active(agent), true)
  assert.equal(router.active(peer), false)
  assert.equal(tools.get('bash'), global)
  assert.equal(tools.get('read', agent), read)
  const linux = tools.get('bash', agent)
  assert.notEqual(linux, original)
  assert.equal(linux.host, 'independent')
  assert.deepEqual(tools.getAll(agent).filter(tool => tool.name === 'bash'), [linux])
  assertObjectJsonSchema(linux.parameters)
  assertObjectJsonSchema(linux.output.schema)
  assert.equal(linux.presentCall(command).card, 'terminal')
  assert.equal(linux.presentCall(null), undefined)
  assert.equal((await call(command, agent, before)).isError, true)
  assert.equal(local.length, 0)
  const during = capture(), cmd = `printf '%s' '${mapping.localRoot}/asdf'`
  const result = await call({ ...command, command: cmd, workdir: `${mapping.localRoot}/src`, timeoutMs: 1000 }, agent, during)
  assert.equal(result.isError, false)
  assert.deepEqual(validateJsonSchemaValue(linux.output.schema, result.value), [])
  assert.match(result.content[0].text, /Fusion Linux/)
  assert.equal(result.value.stdout.text, ok.stdout)
  assert.deepEqual(remote[0].args, { command: cmd, cwd: `${mapping.remoteRoot}/src`, timeoutMs: 1000 })
  assert.equal(remote[0].exec.agent, agent)
  for (const other of [peer, child]) {
    assert.equal(tools.get('bash', other), original)
    assert.deepEqual(tools.getAll(other).filter(tool => tool.name === 'bash'), [original])
    assert.equal((await call(command, other)).value.local, 'bash')
    await assert.rejects(linux.execute(command, { agent: other }), /失效/)
  }
  assert.equal((await call({}, agent, undefined, 'read')).value.local, 'read')
  assert.equal(remote.length, 1)
  await router.disable(agent)
  assert.equal(tools.get('bash', agent), original)
  assert.equal((await call(command, agent, during)).isError, true)
  await assert.rejects(linux.execute(command, { agent }), /失效/)
  assert.equal((await call()).value.local, 'bash')
  assert.deepEqual(local.map(x => x.name), ['bash', 'bash', 'read', 'bash'])
})

test('DSH 主机前缀模式：父子会话可各自启用不同映射，分别撤销且不改变原工具表', core, async t => {
  const { tools, router, local, remote, run, scope, agent, call } = await runtime(t, 'prefix')
  const child = scope(agent).agent, peer = scope().agent
  const original = tools.get('bash', agent)
  const other = { ...mapping, remoteRoot: '/home/other/project' }
  await Promise.all([router.enable(agent, mapping, run), router.enable(child, other, run)])
  assert.notEqual(tools.get('bash', child), tools.get('bash', agent))
  assert.equal(tools.get('bash', peer), original)
  assert.equal(tools.get('other_bash', agent), undefined)
  const both = await Promise.all([call(), call(command, child)])
  assert.deepEqual(both.map(result => result.value.cwd), [mapping.remoteRoot, other.remoteRoot])
  await router.disable(agent)
  assert.equal(tools.get('bash', agent), original)
  assert.equal((await call(command, child)).value.cwd, other.remoteRoot)
  assert.equal(remote.length, 3)
  assert.equal(local.length, 0)
  await router.dispose()
  assert.equal(tools.get('bash', child), original)
})

test('DSH 主机参数模式：不走其他主机，不允许后台、权限提升和非法参数', core, async t => {
  const { tools, router, agent, call, run, remote, local } = await runtime(t, 'parameter')
  await router.enable(agent, mapping, run)
  const linux = tools.get('bash', agent)
  for (const extra of [{ host: 'other' }, { run_in_background: true }, { sandbox_permissions: 'danger-full-access' },
    { justification: 'yes' }, { cwd: '/tmp' }, { workdir: '/tmp' }, { command: 1 }, { command: ' ' }, { command: '\0' },
    { command: '路'.repeat(11000) }, { description: '' }, { timeoutMs: 999 }, { timeoutMs: 2000.5 }, { timeoutMs: 300001 }]) {
    assert.equal((await call({ ...command, ...extra })).isError, true, JSON.stringify(extra))
  }
  for (const extra of [{ parent: {} }, { host: { id: 'other' } }]) {
    await assert.rejects(linux.execute(command, { agent, ...extra }), /失效/)
  }
  assert.equal(local.length + remote.length, 0)
  assert.equal((await call()).isError, false)
  assert.deepEqual(remote[0].args, { command: 'pwd', cwd: mapping.remoteRoot })
})

test('断线、权限变化、切换工作区/主机、工具限制与守卫拒绝均不退回本机', core, async t => {
  const { tools, router, local, remote, agent, call, run } = await runtime(t)
  await router.enable(agent, mapping, async (...args) => {
    await run(...args)
    if (remote.length === 1) throw new Error('SSH disconnected')
    return { ...ok, exitCode: 2, stderr: 'oops', truncated: true }
  })
  const denied = async pattern => {
    const result = await call()
    assert.equal(result.isError, true)
    assert.match(result.content[0].text, pattern)
    assert.equal(router.active(agent), true)
    assert.equal(local.length, 0)
  }
  await denied(/SSH disconnected/)
  for (const [key, value, pattern] of [['mode', 'read-only', /完全访问/], ['dir', '/other', /工作区/],
    ['host', { id: 'else', cwd: '/else' }, /主机/], ['projection', { allowed: [{ kind: 'exec-host', id: 'else' }] }, /主机/]]) {
    agent.session[key] = value
    await denied(pattern)
    delete agent.session[key]
  }
  for (const name of ['bash', 'vm_exec']) {
    const lift = agent.ctx.get('tools').restrict({ deny: [name] })
    await denied(new RegExp(name))
    lift()
    const unguard = tools.guard(exec => exec.name === name ? `拒绝 ${name}` : undefined)
    await denied(/拒绝/)
    unguard()
  }
  assert.equal(remote.length, 1)
  const result = await call()
  assert.equal(result.isError, false)
  assert.equal(result.value.exitCode, 2)
  assert.match(result.content[0].text, /oops\n.*截断.*\n\[exit code: 2\]/)
  assert.equal(local.length, 0)
})

test('权限、工作区、主机、受限或已被占用的工具不能在启用时被绕过', core, async t => {
  const { ctx, tools, router, agent, run } = await runtime(t)
  const original = tools.get('bash', agent)
  const enable = () => router.enable(agent, mapping, run)
  for (const [key, value] of [['mode', 'workspace-write'], ['dir', '/other'], ['host', { id: 'vm', cwd: '/tmp' }],
    ['projection', { allowed: [{ kind: 'local' }, { kind: 'exec-host', id: 'vm' }] }]]) {
    agent.session[key] = value
    await assert.rejects(enable())
    delete agent.session[key]
  }
  for (const name of ['bash', 'vm_exec']) {
    const lift = agent.ctx.get('tools').restrict({ deny: [name] })
    await assert.rejects(enable(), /直接使用/)
    lift()
  }
  const occupying = { ...tools.getRegistration('bash') }
  const remove = agent.ctx.get('tools').register(occupying)
  await assert.rejects(enable())
  assert.equal(tools.getRegistration('bash', agent), occupying)
  remove()
  const undo = agent.ctx.get('tools').register({ ...tools.getRegistration('vm_exec') })
  await assert.rejects(enable(), /直接使用/)
  undo()
  await assert.rejects(router.enable({ session: {}, ctx }, mapping, run))
  assert.equal(router.active(agent), false)
  assert.equal(tools.get('bash', agent), original)
  await enable()
  await assert.rejects(enable(), /已开启/)
  await router.dispose()
  assert.equal(tools.get('bash', agent), original)
  await assert.rejects(enable(), /活动会话/)
})

test('中途切回、调用者取消、Agent 销毁与插件销毁中止执行并清理路由', core, async t => {
  const { ctx, tools, router, agent, call, close, scope, local } = await runtime(t)
  const original = tools.get('bash', agent)
  const peer = scope().agent
  for (const action of ['caller', 'disable', 'agent', 'plugin']) {
    const owner = action === 'plugin' ? peer : agent
    const caller = new AbortController(), started = Promise.withResolvers()
    await router.enable(owner, mapping, (_args, exec) => new Promise(resolve => {
      started.resolve(exec.signal)
      exec.signal.addEventListener('abort', () => resolve(ok), { once: true })
    }))
    const pending = call(command, owner, undefined, 'bash', caller.signal)
    const signal = await started.promise
    if (action === 'caller') caller.abort()
    if (action === 'disable') await router.disable(agent)
    if (action === 'agent') await close()
    if (action === 'plugin') await ctx.fiber.dispose()
    assert.equal(signal.aborted, true)
    assert.equal((await pending).isError, true)
    if (action === 'caller') {
      assert.equal(router.active(agent), true)
      await router.disable(agent)
    }
    if (action !== 'plugin') assert.equal(tools.get('bash', agent), original)
    assert.equal(router.active(owner), false)
  }
  assert.equal(local.length, 0)
})
