import { randomUUID } from 'node:crypto'

// Match the live Agent object, not just its session id. Resuming a delegated
// session does not remove its persisted origin or delegation depth.
export function isPrimary(ctx, agent) {
  const session = agent?.session, header = session?.header
  if (!session?.id || agent.id !== session.id || session.subagent || header?.origin === 'subagent' ||
      (header?.delegationDepth ?? 0) !== 0 || (agent.options?.subagentDepth ?? 0) !== 0 ||
      ctx.get('agents')?.get(session.id) !== agent) return false
  const tree = ctx.get('subagents')
  try { return !tree || tree.rootOf(agent) === agent } catch { return false }
}

// Host-only API for another tool. The outer execution must still be running.
// Never take a session id, agent or permission switch in the consumer payload.
// Dispatch through the native registry, including pre/post policies, guards,
// step visibility and cancellation, rather than invoking a definition directly.
export function provideVm(ctx, registered) {
  const active = new WeakMap(), lifetime = new AbortController()
  ctx.effect(() => () => lifetime.abort(), 'fusion-vm.integration')
  ctx.on('tools/execute', async (exec, next) => {
    if (!exec.agent || exec.parent || registered.has(exec.name)) return next()
    const end = new AbortController()
    active.set(exec, { agent: exec.agent, end })
    try { return await next() } finally { active.delete(exec); end.abort() }
  })

  async function run(name, exec, args) {
    const scope = active.get(exec)
    if (!scope || scope.agent !== exec.agent || !isPrimary(ctx, scope.agent)) throw new Error('请在当前主会话工具执行期间传入原始执行上下文。')
    const { agent, toolStep } = exec
    const signal = AbortSignal.any([exec.signal, scope.end.signal, lifetime.signal])
    signal.throwIfAborted()
    const definition = registered.get(name)
    if (ctx.tools.getRegistration(name, agent) !== definition || ctx.tools.get(name, agent) !== definition ||
        (toolStep && !toolStep.declares(definition))) throw new Error(`当前会话不能直接调用 ${name}。`)
    const calls = [{ type: 'tool-call', id: randomUUID(), name, arguments: JSON.stringify(args) }]
    const batch = await ctx.tools.execute({ calls, agent, signal, toolStep })
    signal.throwIfAborted()
    for (const context of batch.additionalContexts) exec.deferContext(context)
    if (batch.concluded) exec.concludeTurn()
    const { result } = batch.results[0]
    if (result.isError) throw new Error(result.error.message)
    return result.value
  }
  ctx.provide('fusionVm', Object.freeze({
    request: (exec, options = {}) => run('vm_request', exec, options),
    service: (exec, args) => run('vm_service', exec, args),
  }))
}
