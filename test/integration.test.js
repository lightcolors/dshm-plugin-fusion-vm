import test from 'node:test'
import assert from 'node:assert/strict'
import { createRequire } from 'node:module'
import { randomUUID } from 'node:crypto'
import { apply } from '../index.js'

const installed = { skip: !process.env.DSH_INSTALL_DIR, timeout: 6000 }

// Real Cordis scopes, native root, tool step and policy pipeline. There is no
// web server, SSH connection, user storage or VM in these tests.
async function fixture(t) {
  const resolve = createRequire(process.env.DSH_INSTALL_DIR + '/package.json').resolve
  const { Context } = await import(resolve('@deepseek-ai/cordis'))
  const { ToolsService } = await import(resolve('@deepseek-ai/dsh-tools'))
  const { ToolStep } = await import(resolve('@deepseek-ai/dsh-tools/pipeline'))
  const { createScope } = await import(resolve('@deepseek-ai/dsh-scope'))
  const { NativeToolRegistry } = await import(resolve('@deepseek-ai/dsh-tool-registry-native'))
  const { CommandRuntime } = await import(resolve('@deepseek-ai/dsh-commands'))
  const ctx = new Context(), agent = { id: 'main', session: { id: 'main' } }
  t.after(() => ctx.fiber.dispose())
  const state = { agent, events: [] }
  ctx.provide('systemPrompt', { tools: () => () => {} })
  ctx.provide('sandboxPolicy', { resolve: () => ({ mode: 'danger-full-access' }) })
  ctx.provide('workingDirectory', { get: () => '/project', host: () => undefined })
  ctx.provide('agents', { get: id => id === agent.id ? state.agent : undefined })
  ctx.provide('storageDomain', { open: async () => { throw new Error('不得访问档案') } })
  new ToolsService(ctx); new CommandRuntime(ctx)
  const { tools } = ctx
  tools.setRoot(new NativeToolRegistry())
  const scope = createScope(ctx, agent)
  agent.ctx = scope.ctx
  t.after(() => scope.dispose())
  apply(ctx)
  ctx.on('tools/execute', (exec, next) => {
    state.events.push({ agent: exec.agent, name: exec.name, args: exec.arguments, callId: exec.callId })
    return next()
  })
  const consumer = {
    name: 'sample_preview', description: 'fixture', host: 'independent', timeoutMs: 200000,
    parameters: { type: 'object', additionalProperties: true },
    output: { schema: { type: 'object', additionalProperties: true }, render: () => [{ type: 'text', text: 'fixture' }] },
    async execute(args, exec) {
      state.last = exec
      const api = ctx.get('fusionVm')
      if (args.kind === 'copy') return api.service({ ...exec }, { action: 'list' })
      if (args.kind === 'request') return api.request(exec, { mode: 'read', reason: '测试预览' })
      return api.service(exec, args)
    },
  }
  tools.register(consumer)
  const capture = () => ToolStep.capture(tools, agent)
  async function call(args, toolStep = capture(), signal = AbortSignal.timeout(3000)) {
    const calls = [{ type: 'tool-call', id: randomUUID(), name: consumer.name, arguments: JSON.stringify(args) }]
    const batch = await tools.execute({ agent, signal, toolStep, calls })
    return batch.results[0].result
  }
  return { call, ctx, agent, state, tools, capture }
}

test('真实上层插件门面将原 Agent 和取消信号送入原生工具管线，不附加主机会话参数', installed, async t => {
  const { call, ctx, agent, state, tools } = await fixture(t)
  assert.deepEqual(Object.keys(ctx.get('fusionVm')).sort(), ['request', 'service'])
  for (const name of ['vm_request', 'vm_connect', 'vm_read', 'vm_exec', 'vm_service', 'vm_write', 'vm_terminal', 'vm_status']) {
    assert.ok(tools.getRegistration(name).timeoutMs > 180000)
  }
  const request = await call({ kind: 'request' })
  assert.equal(request.isError, false, request.error?.message); assert.equal(request.value.outcome, 'unavailable')
  const service = await call({ action: 'list' })
  assert.equal(service.isError, false, service.error?.message); assert.equal(service.value.executed, false)
  assert.deepEqual(state.events.map(e => e.name), ['sample_preview', 'vm_request', 'sample_preview', 'vm_service'])
  assert.ok(state.events.every(e => e.agent === agent)); assert.equal(new Set(state.events.map(e => e.callId)).size, 4)
  assert.deepEqual({ ...state.events[1].args }, { mode: 'read', reason: '测试预览' })
  assert.equal((await call({ action: 'list', sessionId: 'other' })).isError, true)
  assert.equal((await call({ action: 'enable' })).isError, true)
})

test('上层接口拒绝过期执行对象、复制的上下文、同 ID 替身与子会话', installed, async t => {
  const { call, ctx, agent, state } = await fixture(t)
  const api = ctx.get('fusionVm')
  await assert.rejects(api.request({ agent, signal: AbortSignal.timeout(2000) }), /执行上下文/)
  assert.match((await call({ kind: 'copy' })).error.message, /执行上下文/)
  await assert.rejects(api.service(state.last, { action: 'list' }), /执行上下文/)
  state.agent = { ...agent }
  assert.match((await call({ action: 'list' })).error.message, /主会话/)
  state.agent = agent; agent.session.header = { origin: 'subagent' }
  assert.match((await call({ kind: 'request' })).error.message, /主会话/)
  assert.ok(state.events.every(e => e.name === 'sample_preview'))
})

test('上层接口不能绕过工具守卫、局部禁用、步骤声明或同名工具替换', installed, async t => {
  const { call, state, agent, tools, capture } = await fixture(t)
  const undo = tools.guard(exec => exec.name === 'vm_service' ? 'deny-preview' : undefined)
  assert.match((await call({ action: 'list' })).error.message, /deny-preview/)
  await undo()
  const scoped = agent.ctx.get('tools')
  const release = scoped.restrict({ deny: ['vm_service'] })
  const restricted = capture()
  assert.match((await call({ action: 'list' })).error.message, /vm_service/)
  await release()
  assert.match((await call({ action: 'list' }, restricted)).error.message, /vm_service/)
  const restore = scoped.register({ ...tools.getRegistration('vm_service'), async execute() { throw new Error('unexpected') } })
  assert.match((await call({ action: 'list' })).error.message, /不能直接调用/)
  await restore()
  assert.ok(state.events.every(e => e.name === 'sample_preview'))
})

test('取消真实外层插件调用会中止其内部工具管线，不能泄漏会话能力', installed, async t => {
  const { ctx, call, state } = await fixture(t)
  const entered = Promise.withResolvers(), abort = new AbortController()
  ctx.on('tools/execute', async (exec, next) => {
    if (exec.name === 'vm_request') {
      entered.resolve(exec.signal)
      await new Promise(resolve => exec.signal.addEventListener('abort', resolve, { once: true }))
    }
    return next()
  })
  const pending = call({ kind: 'request' }, undefined, abort.signal)
  const inner = await Promise.race([entered.promise, pending.then(result => { throw new Error(result.error?.message ?? 'inner not reached') })])
  abort.abort(); assert.equal((await pending).isError, true); assert.equal(inner.aborted, true)
  await assert.rejects(ctx.get('fusionVm').request(state.last), /执行上下文/)
})
