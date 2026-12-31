import { randomUUID } from 'node:crypto'
import { isDeepStrictEqual } from 'node:util'
import { Automation } from './automation.js'
import { FusionBridge } from './bridge.js'
import { DEFAULT_KEY, parseTarget, quote } from './ssh.js'
import { Profiles, normalizeProfile } from './profiles.js'
import { Pairing, authorizeCommand } from './pairing.js'
import { NativePanel } from './panel.js'
import { LinuxRouting, mapDirectory } from './routing.js'
import { ConnectionRequests, requestOptions, waitingResult } from './requests.js'
import { validateService } from './services.js'
import { isPrimary } from './integration.js'

export const channel = '/fusion-vm'
const actions = {
  status: [], overview: [], keys: [], save: ['profile'], remove: ['id'], connect: ['profile', 'save'],
  generate: [], trust: ['fingerprint'], authorize: [], instructions: [], retry: [],
  check: [], enable: [], readonly: [], off: [], terminal: [], close: [], linux: [], local: [],
  service: ['op', 'id', 'expectedStartedAt'],
}
const inactive = '请打开对应的活动会话后重试。'
const changed = '连接或授权状态已变化。请刷新后重试。'
const conflict = '正在处理另一项连接操作，请稍后重试。'
const failure = message => ({ ok: false, error: { code: 'fusion-vm/request', message, details: {} } })
const targetOf = profile => parseTarget(profile.address, profile.key)
const rotate = state => { state.token = randomUUID() }

function verifyFields(input, allowed) {
  if (!input || typeof input !== 'object' || Array.isArray(input) ||
      Object.keys(input).some(field => !allowed.includes(field))) throw new Error('不支持的连接参数。')
}

function request(input) {
  if (!Object.hasOwn(actions, input?.action) || typeof input.action !== 'string' ||
      typeof input.sessionId !== 'string' || !input.sessionId || input.sessionId.length > 256) {
    throw new Error('无效的会话或操作。')
  }
  verifyFields(input, ['action', 'sessionId', 'token', ...actions[input.action]])
  if (input.profile !== undefined) verifyFields(input.profile, ['id', 'name', 'address', 'key', 'localRoot', 'remoteRoot'])
  if (input.save !== undefined && typeof input.save !== 'boolean') throw new Error('保存选项无效。')
  if (input.action === 'service') {
    if (!['stop', 'restart', 'logs'].includes(input.op)) throw new Error('请选择已存在的后台服务。')
    validateService({ action: input.op, id: input.id })
    if (typeof input.expectedStartedAt !== 'string' || input.expectedStartedAt.length !== 24) throw new Error('请刷新并重新选择服务。')
  }
  if (Buffer.byteLength(JSON.stringify(input)) > 32768) throw new Error('连接参数过长。')
  return input
}

// Profile operations do not have any authority to bind, trust, or enable a VM.
export async function profileOperation(store, { action, ...fields }) {
  if (action === 'list') {
    verifyFields(fields, [])
    return { profiles: await store.list() }
  }
  if (action === 'save') return { profile: await store.save(normalizeProfile(fields)) }
  if (action === 'remove') {
    verifyFields(fields, ['id'])
    if (typeof fields.id !== 'string' || !fields.id) throw new Error('请选择要删除的连接。')
    await store.remove(fields.id)
    return { removed: fields.id }
  }
  throw new Error('连接档案只支持 list、save、remove。')
}

function mappingOf(workspace, profile, probe) {
  if (!workspace || !probe) return null
  const localRoot = profile?.localRoot || workspace
  const remoteRoot = profile?.remoteRoot || probe.home
  if (!remoteRoot || localRoot !== workspace) return null
  const mapping = { localRoot, remoteRoot }
  try { mapDirectory(mapping) } catch { return null }
  return mapping
}

export class FusionController {
  #sessions = new Map()
  #cleanups = new Set()
  #disposed = false

  constructor(ctx, services = {}) {
    this.ctx = ctx
    this.bridge = services.bridge ?? new FusionBridge(ctx.sandboxPolicy)
    this.pairing = services.pairing ?? new Pairing()
    this.profiles = new Automation(ctx, services.profiles ?? new Profiles(ctx), this.pairing, this.bridge.launch,
      () => Promise.allSettled([...this.#sessions].map(([agent, state]) => {
        if (state.automatic || state.verifying) return this.#revoke(agent, state, false)
      })))
    this.panel = services.panel ?? new NativePanel(ctx)
    this.routing = services.routing ?? new LinuxRouting(ctx)
    this.requests = services.requests ?? new ConnectionRequests()
    this.canInvite = services.canInvite ?? (() => !!ctx.get('connection') && !!ctx.get('webServer'))
    this.bridge.onLoss = (agent, binding) => {
      if (this.bridge.current(agent) !== binding) return
      const state = this.#sessions.get(agent)
      // A failed first public-key check is part of pairing, not a disconnect.
      if (!state?.pending) this.requests.finish(agent, 'disconnected')
      if (state) {
        if (!state.pending) state.autoBlocked = true
        rotate(state)
      }
      return this.panel.close(agent)
    }
  }

  #session(agent) {
    if (this.#disposed || !agent?.ctx || !agent.session) throw new Error(inactive)
    let state = this.#sessions.get(agent)
    if (state) return state
    state = { token: randomUUID(), stop: new AbortController(), pending: null, profile: null, busy: false,
      automatic: null, autoBlocked: false, verifying: false }
    state.detach = agent.ctx.effect(() => async () => {
      this.#sessions.delete(agent)
      this.requests.finish(agent, 'disconnected')
      state.stop.abort()
      await Promise.allSettled([this.bridge.unbind(agent), this.panel.close(agent), this.routing.disable(agent)])
    }, 'fusion-vm.session')
    this.#sessions.set(agent, state)
    return state
  }

  #fullPreset(agent) {
    const { header } = agent.session
    // Auto review can have the very same sandbox mode as Full Access.
    if (!header || header.origin != null || header.parentSession != null) return false
    try { return this.ctx.get('permissionPresets')?.current(agent.session) === 'danger-full-access' }
    catch { return false }
  }

  #guard(agent, signal) {
    signal?.throwIfAborted()
    if (this.#disposed || !isPrimary(this.ctx, agent)) throw new Error(inactive)
    this.bridge.assertAccess(agent)
    if (this.ctx.get('workingDirectory')?.host(agent.session)) throw new Error('请先切回本机工作区，不能在其他远程主机上启用融合虚拟机。')
    const grant = this.#sessions.get(agent)?.automatic
    if (grant && (!this.#fullPreset(agent) || !this.profiles.matches(grant) ||
        (grant.profile.localRoot && grant.profile.localRoot !== this.ctx.workingDirectory.get(agent.session)))) throw new Error(changed)
  }

  async #revoke(agent, state, restoreLocal, editing = false) {
    if (!editing) this.requests.finish(agent, 'disconnected')
    state.stop.abort()
    state.stop = new AbortController()
    state.autoBlocked = true
    state.automatic = null
    state.profile = state.pending = null
    rotate(state)
    // Never silently restore local Bash on a failed network operation or policy change.
    const closing = [this.bridge.unbind(agent), this.panel.close(agent)]
    if (restoreLocal) { state.routed = null; closing.push(this.routing.disable(agent)) }
    await Promise.all(closing)
  }

  // The post-commit session event is fire-and-forget. Remove capabilities
  // synchronously, then drain the owned transports before plugin disposal.
  restrict(session, automaticOnly = false) {
    if (this.#disposed) return
    const agent = this.ctx.agents.get(session.id), state = this.#sessions.get(agent)
    if (!state || agent.session !== session) return
    if (automaticOnly && !state.automatic && !state.verifying) return
    const cleanup = this.#revoke(agent, state, false)
    this.#cleanups.add(cleanup)
    const done = () => this.#cleanups.delete(cleanup)
    cleanup.then(done, done)
  }

  async #access(agent, signal) {
    signal?.throwIfAborted()
    try { this.#guard(agent) } catch (error) {
      const state = this.#sessions.get(agent)
      if (state && (state.verifying || state.pending || this.requests.current(agent) || this.bridge.current(agent) || this.panel.status(agent).open)) {
        await this.#revoke(agent, state, false)
      }
      throw error
    }
  }

  #ready(agent, state, mode) {
    const binding = this.bridge.current(agent)
    if (!binding?.lastProbe || state.pending || (mode === 'execute' && !binding.enabled)) return false
    if (state.profile?.remoteRoot && !this.#snapshot(agent, state).mapping) return false
    return !state.busy && !binding.releasing
  }

  #notify(agent, state) {
    const request = this.requests.current(agent)
    if (!request || this.#sessions.get(agent) !== state) return
    if (!isPrimary(this.ctx, agent)) return this.requests.finish(agent, 'changed')
    if (this.#ready(agent, state, request.mode)) this.requests.finish(agent, 'ready', request.id)
  }

  async #invite(method, input, signal) {
    const watch = method === 'watch'
    verifyFields(input, ['sessionId', watch ? 'after' : 'id'])
    const { sessionId } = input, id = watch ? input.after : input.id
    if (!sessionId || typeof sessionId !== 'string' || sessionId.length > 256 || typeof id !== 'string' ||
        (id !== '' || !watch) && !/^[a-f0-9-]{36}$/.test(id)) throw new Error('无效的会话或连接请求。')
    const lookup = key => {
      const agent = this.ctx.agents.get(key)
      if (agent?.id === key && isPrimary(this.ctx, agent)) return agent
    }
    signal.throwIfAborted()
    if (watch) {
      const request = await this.requests.watch(sessionId, id, lookup, signal)
      if (!request) return { ok: true, value: { request: null } }
      const agent = lookup(sessionId)
      if (agent) await this.#access(agent, signal)
      signal.throwIfAborted()
      const current = agent && lookup(sessionId) === agent && this.requests.current(agent) === request
      return { ok: true, value: { request: current ? request : null } }
    }
    // The only answer accepted from a client here is a refusal. A successful
    // request always follows the normal owner-only connect/check/enable path.
    return { ok: true, value: { cancelled: this.requests.finish(lookup(sessionId), 'declined', id) } }
  }

  #snapshot(agent, state) {
    const binding = this.bridge.current(agent)
    const workspace = this.ctx.get('workingDirectory')?.get(agent.session) ?? ''
    const view = binding?.status() ?? { bound: false }
    const profile = state.profile ?? (binding && normalizeProfile({ address: binding.target.label, key: binding.target.key }))
    const mapping = mappingOf(workspace, profile, view.lastProbe)
    const stale = this.routing.active(agent) && state.routed &&
      (state.routed.localRoot !== mapping?.localRoot || state.routed.remoteRoot !== mapping?.remoteRoot)
    return { services: [], ...view, token: state.token, workspace, defaultKey: DEFAULT_KEY,
      profile: profile ?? null, pending: state.pending ? { ...state.pending } : null,
      mapping: stale ? null : mapping,
      backend: this.routing.active(agent) ? 'linux' : 'local',
      native: this.panel.status(agent), busy: !!(state.busy || view.busy) }
  }

  // Called only by the authenticated owner transport. No command or tool accepts this payload.
  async rpc(method, input, signal, peer) {
    if (peer?.principal?.kind !== 'owner' || !['manage', 'watch', 'decline', 'automation'].includes(method)) return failure('只有当前配置的所有者可管理虚拟机。')
    if (peer.signal) signal = AbortSignal.any([signal, peer.signal])
    try {
      if (this.#disposed) throw new Error(inactive)
      if (method === 'automation') {
        verifyFields(input, ['revision', 'profile'])
        return { ok: true, value: await this.profiles.settings(input, signal) }
      }
      if (method !== 'manage') return await this.#invite(method, input, signal)
      const data = request(input)
      signal.throwIfAborted()
      let agent = this.ctx.agents.get(data.sessionId)
      // Opening the manager may resume the selected conversation. Ambient badge
      // reads and stale action buttons must never start or revive an Agent.
      if (!agent && data.action === 'overview') {
        const restored = await this.ctx.get('sessionController')?.resolveAgent(data.sessionId)
        signal.throwIfAborted()
        if (restored?.agent === this.ctx.agents.get(data.sessionId)) agent = restored?.agent
      }
      if (!agent || agent.session.id !== data.sessionId || !isPrimary(this.ctx, agent)) throw new Error(inactive)
      const state = this.#session(agent)
      const mutating = !['overview', 'status'].includes(data.action)
      if (mutating && state.token !== data.token) throw new Error(changed)
      const cleanup = ['off', 'local', 'close'].includes(data.action)
      let restricted
      try {
        if (cleanup) this.#guard(agent, signal)
        else await this.#access(agent, signal)
      } catch (error) {
        if (signal.aborted || (mutating && !cleanup)) throw error
        restricted = error.message
      }
      let extra
      if (mutating) {
        if (state.busy || state.token !== data.token) throw new Error(state.busy ? conflict : changed)
        const combined = AbortSignal.any([state.stop.signal, signal])
        state.busy = true
        try { extra = await this.#user(agent, state, data, combined) }
        finally { state.busy = false; if (data.action !== 'service') rotate(state) }
      }
      signal.throwIfAborted()
      if (this.#sessions.get(agent) !== state || !isPrimary(this.ctx, agent)) throw new Error(inactive)
      if (restricted) return { ok: true, value: { token: state.token, restricted,
        backend: this.routing.active(agent) ? 'linux' : 'local' } }
      if (mutating) this.#notify(agent, state)
      const value = { ...this.#snapshot(agent, state), ...extra }
      if (['overview', 'save', 'remove', 'connect'].includes(data.action)) {
        try { Object.assign(value, await profileOperation(this.profiles, { action: 'list' })) }
        catch (error) { value.profileError = error.message }
      }
      return { ok: true, value }
    } catch (error) {
      if (signal.aborted) throw error
      // Don't surface internal JS exceptions or local syscall details to the panel.
      if (error?.name !== 'Error' || error.syscall) return failure('本机未能完成操作，请刷新状态后重试。')
      return failure(error.message || '虚拟机操作失败。')
    }
  }

  async #user(agent, state, data, signal) {
    const { action } = data
    if (action === 'off') return this.#revoke(agent, state, true, !!state.pending)
    if (action === 'local') { await this.routing.disable(agent); state.routed = null; return }
    if (action === 'close') return this.panel.close(agent)
    this.#guard(agent, signal)
    if (action === 'keys') {
      const keys = await this.pairing.identities()
      this.#guard(agent, signal)
      return { keys }
    }
    if (action === 'remove') return profileOperation(this.profiles, { action, id: data.id })
    if (action === 'save') {
      const { profile } = await profileOperation(this.profiles, { ...normalizeProfile(data.profile), action })
      return { saved: profile }
    }
    if (action === 'connect') {
      if (state.pending || this.bridge.current(agent) || this.routing.active(agent)) throw new Error('请先断开原连接并切回本机。')
      let profile = normalizeProfile(data.profile)
      if (data.save) profile = (await profileOperation(this.profiles, { ...profile, action: 'save' })).profile
      this.#guard(agent, signal)
      state.pending = { profile, phase: 'retry' }
      return this.#pair(agent, state, 'connect', data, signal)
    }
    if (['retry', 'generate', 'trust', 'authorize', 'instructions'].includes(action)) {
      if (!state.pending || this.bridge.current(agent)) throw new Error(changed)
      return this.#pair(agent, state, action, data, signal)
    }
    const binding = this.bridge.current(agent)
    if (!binding) throw new Error('尚未连接虚拟机。')
    if (action === 'service') {
      // Confirmations can outlive a restart in the agent or another window.
      // Compare before entering the synchronous per-binding operation lock.
      const current = binding.status().services.find(item => item.id === data.id)
      if (!current || current.startedAt !== data.expectedStartedAt) throw new Error('本会话服务已变化，请刷新并重新确认。')
      const service = await this.#service(agent, state, { action: data.op, id: data.id }, { agent, signal })
      this.#guard(agent, signal)
      if (this.bridge.current(agent) !== binding || !binding.enabled) throw new Error(changed)
      return { service }
    }
    if (action === 'check') {
      await this.#probe(agent, signal)
      return
    }
    if (['enable', 'readonly'].includes(action)) {
      const result = await this.#mode(agent, action, signal)
      if (result.kind === 'error') throw new Error(result.text)
      return
    }
    const { mapping } = this.#snapshot(agent, state)
    if (!binding.lastProbe || binding.active) throw new Error('请完成连接检测后再试。')
    if (state.profile?.localRoot && !mapping) throw new Error('当前工作区与保存的路径不符。请断开后修改目录映射。')
    if (action === 'terminal') {
      await this.panel.open(agent, binding.target, { cwd: mapping?.remoteRoot, signal })
      return
    }
    if (action !== 'linux' || !binding.enabled) throw new Error('请先授权当前会话执行 Linux 命令。')
    if (!mapping) throw new Error('无法确定工作区映射。请在连接中填写两端的目录。')
    const checked = await this.#remote('vm_exec', { command: 'test -x /bin/bash', cwd: mapping.remoteRoot }, { agent, signal })
    this.#guard(agent, signal)
    if (checked.exitCode !== 0) throw new Error('无法访问 Linux 目录或 /bin/bash。请检查路径与权限。')
    if (this.bridge.current(agent) !== binding || !binding.enabled || !binding.lastProbe ||
        this.ctx.workingDirectory.get(agent.session) !== mapping.localRoot) throw new Error(changed)
    await this.routing.enable(agent, mapping, (args, exec) => {
      if (exec.agent !== agent || this.bridge.current(agent) !== binding || !binding.enabled ||
          !this.#snapshot(agent, state).mapping) throw new Error(changed)
      return this.tool('vm_exec', args, exec)
    })
    state.routed = mapping
  }

  async #pair(agent, state, action, data, signal) {
    const draft = state.pending
    const target = targetOf(draft.profile)
    const check = () => {
      this.#guard(agent, signal)
      if (state.pending !== draft || this.bridge.current(agent)) throw new Error(changed)
    }
    if (this.panel.status(agent).open) throw new Error('请等待授权终端退出或先关闭它。')
    if (action === 'generate' && (draft.phase !== 'key' || target.key !== DEFAULT_KEY)) throw new Error(changed)
    if (action === 'trust' && (draft.phase !== 'trust' || !draft.fingerprint || data.fingerprint !== draft.fingerprint)) throw new Error(changed)
    const installing = action === 'authorize' || action === 'instructions'
    if (installing && draft.phase !== 'authorize') throw new Error(changed)
    const key = await this.pairing.key(target, action === 'generate')
    check()
    if (!key.exists) {
      draft.phase = 'key'; delete draft.keyFingerprint; delete draft.fingerprint
      return
    }
    if ((action === 'trust' || installing) && key.fingerprint !== draft.keyFingerprint) {
      draft.phase = 'retry'
      throw new Error('客户端密钥已变化，请重新检测。')
    }
    draft.keyFingerprint = key.fingerprint
    // A failed scan must not leave a working key labelled missing, or a stale
    // host fingerprint available for a second confirmation.
    draft.phase = 'retry'
    const host = action === 'trust'
      ? await this.pairing.trust(target, data.fingerprint, signal)
      : await this.pairing.scan(target, signal)
    check()
    if (!host.fingerprint || (installing && host.fingerprint !== draft.fingerprint)) {
      draft.phase = 'retry'
      throw new Error('虚拟机主机指纹已变化，请重新核对。')
    }
    draft.fingerprint = host.fingerprint
    if (!host.trusted) { draft.phase = 'trust'; return }
    if (installing) {
      draft.phase = 'authorize'
      await this.pairing.verifyIdentity(target, key.fingerprint, signal)
      check()
      const authorize = authorizeCommand(key.publicKey)
      if (action === 'instructions') {
        const fingerprint = quote(host.fingerprint)
        return { instructions: `(test "$(id -un)" = ${quote(target.user)} && test "$(ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub | awk '{print $2}')" = ${fingerprint} && ( ${authorize} ))` }
      }
      await this.panel.open(agent, target, { authorize, signal })
      return
    }
    const binding = this.bridge.bind(agent, target)
    try {
      await this.#probe(agent, signal)
      this.#guard(agent, signal)
      if (state.pending !== draft || this.bridge.current(agent) !== binding) throw new Error(changed)
      state.profile = draft.profile
      state.pending = null
    } catch (error) {
      if (this.bridge.current(agent) === binding) await this.bridge.unbind(agent)
      if (error.code !== 'FUSION_AUTH') throw error
      draft.phase = 'authorize'
    }
  }

  async #mode(agent, action, signal) {
    const state = this.#sessions.get(agent)
    if (action === 'enable' && state?.profile?.remoteRoot && this.bridge.current(agent)?.lastProbe && !this.#snapshot(agent, state).mapping) {
      throw new Error('工作区已更改，请先断开并重新核对映射。')
    }
    const result = await this.bridge.command({ agent, signal, rawInput: action })
    if (result.kind === 'success' && action === 'readonly') {
      state.autoBlocked = true
      this.requests.finish(agent, 'disconnected')
      await Promise.all([this.panel.close(agent), this.routing.disable(agent)])
    }
    return result
  }

  #probe(agent, signal) { return this.bridge.tool('vm_connect', {}, { agent, signal }) }

  async #remote(name, args, exec) {
    const { agent } = exec
    const binding = this.bridge.current(agent)
    try { return await this.bridge.tool(name, args, exec) }
    catch (error) {
      if (error.sshDisconnected && binding && this.bridge.current(agent) === binding) {
        // The last check no longer reflects a usable connection. Leave any
        // Linux Bash route installed but locked until the user re-authorizes.
        await binding.invalidate()
        throw new Error(`${error.message} 已暂停执行，请重新检测并授权。`)
      }
      throw error
    }
  }

  async command({ rawInput, agent, signal }) {
    const action = rawInput.trim()
    const input = { rawInput, agent, signal }
    if (!action || action === 'help') return this.bridge.command(input)
    try {
      const state = this.#session(agent)
      if (action === 'off') {
        await this.#revoke(agent, state, true)
        return { kind: 'success', text: '已断开并恢复本机 Bash，已尝试停止托管服务。远端任务可能仍在运行。' }
      }
      await this.#access(agent, signal)
      if (state.busy || state.pending) throw new Error('请先在「Linux 虚拟机」完成配对或用 /fusionvm off 取消。')
      if (action === 'status') {
        const result = await this.bridge.command(input)
        if (this.routing.active(agent)) result.text += '\n当前会话 Bash：Linux。'
        return result
      }
      if (/^bind\s/.test(action) && this.routing.active(agent)) throw new Error('请先 /fusionvm off。')
      state.busy = true
      try {
        if (action === 'enable' || action === 'readonly') return await this.#mode(agent, action, signal)
        return await this.bridge.command(input)
      } finally { state.busy = false; rotate(state); this.#notify(agent, state) }
    } catch (error) { return { kind: 'error', text: error.message } }
  }

  async #service(agent, state, args, exec) {
    validateService(args)
    // A changed workspace must never start/restart a job in a stale directory.
    // Users can still stop an owned job without switching back to that folder.
    if (state?.profile?.remoteRoot && ['start', 'restart'].includes(args.action)) {
      const { mapping } = this.#snapshot(agent, state)
      if (!mapping) throw new Error('工作区已更改，请重新核对连接与映射。')
      if (args.action === 'start' && !args.cwd?.startsWith('/')) args = { ...args, cwd: mapDirectory(mapping, args.cwd) }
    }
    return this.#remote('vm_service', args, exec)
  }

  // Verify without binding or replaying the caller's operation. Recheck the
  // same live session, selection and workspace before committing any access.
  async #automatic(agent, state, mode, cwd, signal) {
    const binding = this.bridge.current(agent), stop = state.stop.signal
    const eligible = () => !state.autoBlocked && !state.pending && !this.requests.current(agent) &&
      !this.routing.active(agent) && this.#fullPreset(agent) && this.bridge.current(agent) === binding &&
      (!binding || (state.profile?.id && binding.lastProbe && !binding.enabled && !binding.active && !binding.releasing))
    if (state.busy || !eligible()) return
    const grant = await this.profiles.current().catch(() => null)
    signal.throwIfAborted()
    if (stop.aborted) return 'disconnected'
    if (!grant || !this.profiles.matches(grant) || state.busy || !eligible()) return
    const { profile } = grant
    if ((profile.localRoot && profile.localRoot !== cwd) || (binding &&
        (!isDeepStrictEqual(profile, state.profile) || !isDeepStrictEqual(binding.target, targetOf(profile))))) return
    const check = () => {
      this.#guard(agent, signal)
      return !stop.aborted && this.#sessions.get(agent) === state && this.profiles.matches(grant) && eligible() &&
        this.ctx.workingDirectory.get(agent.session) === cwd
    }
    if (!check()) return 'changed'
    state.busy = state.verifying = true
    try {
      const combined = AbortSignal.any([signal, stop, AbortSignal.timeout(30000)])
      const { target, checked } = await this.profiles.verify(profile, combined, grant)
      combined.throwIfAborted()
      if (!check()) return 'changed'
      if (profile.localRoot && !mappingOf(cwd, profile, checked)) return
      const current = binding ?? this.bridge.bind(agent, target, checked)
      current.lastProbe = checked
      current.enabled = mode === 'execute'
      state.profile = profile
      state.automatic = grant
      rotate(state)
    } catch {
      signal.throwIfAborted()
      if (stop.aborted) return 'disconnected'
      if (!check()) return 'changed'
      // A failed upgrade must not leave a stale automatic read binding usable.
      if (state.automatic) await this.#revoke(agent, state, false)
    } finally { state.busy = state.verifying = false }
  }

  async request(args, { agent, signal }) {
    const options = requestOptions(args)
    if (!isPrimary(this.ctx, agent)) return waitingResult('unavailable')
    await this.#access(agent, signal)
    this.#guard(agent, signal)
    const state = this.#session(agent)
    const cwd = this.ctx.get('workingDirectory')?.get(agent.session)
    if (!this.#ready(agent, state, options.mode)) {
      const stopped = await this.#automatic(agent, state, options.mode, cwd, signal)
      signal.throwIfAborted()
      if (stopped) return waitingResult(stopped)
      if (this.#sessions.get(agent) !== state || this.ctx.workingDirectory.get(agent.session) !== cwd) return waitingResult('changed')
      this.#guard(agent, signal)
    }
    if (!this.#ready(agent, state, options.mode)) {
      if (!this.canInvite()) return waitingResult('unavailable')
      const binding = this.bridge.current(agent)
      if (state.busy || binding?.active || binding?.releasing) throw new Error(conflict)
      if (binding?.lastProbe && state.profile?.remoteRoot && !this.#snapshot(agent, state).mapping) return waitingResult('changed')
      const outcome = await this.requests.wait(agent, options, signal)
      if (outcome === 'declined' || outcome === 'timeout') state.autoBlocked = true
      if (outcome !== 'ready') return waitingResult(outcome)
    }
    signal.throwIfAborted()
    if (this.#sessions.get(agent) !== state || !isPrimary(this.ctx, agent)) return waitingResult('changed')
    await this.#access(agent, signal)
    if (this.#sessions.get(agent) !== state || !isPrimary(this.ctx, agent) ||
        this.ctx.get('workingDirectory')?.get(agent.session) !== cwd || !this.#ready(agent, state, options.mode)) return waitingResult('changed')
    const { target, mode, backend, mapping } = this.#snapshot(agent, state)
    return { ready: true, outcome: 'ready', bound: true, target, mode, backend, mapping,
      ...(state.automatic ? { automatic: true } : {}),
      message: '已满足本次权限请求。请核对虚拟机目标和工作目录，继续原任务。' }
  }

  // Called at the public tool boundary, not by the Bash router or passive UI.
  // Never retain, silently redirect, or replay a command to a newly chosen VM.
  async agentCall(name, args, exec) {
    const { agent } = exec
    if (name === 'vm_request') return this.request(args, exec)
    if (name === 'vm_service') validateService(args)
    const binding = this.bridge.current(agent)
    if (name === 'vm_status') {
      const wanted = args.request ?? 'auto'
      const mode = wanted === 'auto' ? (binding?.lastProbe ? 'none' : 'read') : wanted
      if (mode !== 'none') {
        const result = await this.request({ mode }, exec)
        if (!result.ready) return { ...result, bound: !!this.bridge.current(agent) }
        const status = await this.tool(name, {}, exec)
        if (!status.bound || !status.lastProbe || status.target !== result.target || (mode === 'execute' && status.mode !== 'enabled')) {
          return { ...waitingResult('changed'), bound: !!status.bound }
        }
        return { ...status, ready: true, message: result.message }
      }
      return this.tool(name, {}, exec)
    }
    if (name === 'vm_profiles' || (name === 'vm_connect' && binding)) return this.tool(name, args, exec)
    const mode = name === 'vm_read' || name === 'vm_connect' ? 'read' : 'execute'
    if (!binding?.lastProbe || (mode === 'execute' && !binding.enabled)) {
      const result = await this.request({ mode }, exec)
      if (!result.ready) return result
      if (name === 'vm_connect') return this.bridge.current(agent)?.lastProbe ?? waitingResult('changed')
      return { ...result, executed: false, message: '连接已就绪，原操作尚未执行。请核对目标和工作目录，继续原任务并重新调用所需工具，不要改在本机执行。' }
    }
    return this.tool(name, args, exec)
  }

  async tool(name, args, exec) {
    const { agent, signal } = exec
    const state = this.#sessions.get(agent)
    const binding = this.bridge.current(agent)
    if (name === 'vm_status' && !state) return this.bridge.tool(name, args, exec)
    await this.#access(agent, signal)
    if (this.#sessions.get(agent) !== state || this.bridge.current(agent) !== binding) throw new Error(changed)
    if (name === 'vm_profiles') return profileOperation(this.profiles, args)
    if (name === 'vm_status') {
      const status = await this.bridge.tool(name, args, exec)
      return { ...status, backend: this.routing.active(agent) ? 'linux' : 'local',
        ...(state.automatic ? { automatic: true } : {}),
        mapping: this.#snapshot(agent, state).mapping, nativeTerminal: this.panel.status(agent).open }
    }
    if (state?.busy || state?.pending) throw new Error(conflict)
    if (name === 'vm_service') return this.#service(agent, state, args, exec)
    if (name === 'vm_connect') {
      try { return await this.#probe(agent, signal) } finally { if (state) { rotate(state); this.#notify(agent, state) } }
    }
    if (state?.profile?.remoteRoot) {
      const { mapping } = this.#snapshot(agent, state)
      if (!mapping) throw new Error('请核对工作区映射并重新检测连接。')
      if ((name === 'vm_read' || name === 'vm_write') && !args.path.startsWith('/')) {
        args = { ...args, path: mapDirectory(mapping, args.path) }
      }
      if ((name === 'vm_exec' || (name === 'vm_terminal' && args.action === 'open')) && !args.cwd?.startsWith('/')) {
        args = { ...args, cwd: mapDirectory(mapping, args.cwd) }
      }
    }
    return this.#remote(name, args, exec)
  }

  async dispose() {
    this.#disposed = true
    this.requests.dispose()
    const closing = this.profiles.dispose()
    await Promise.allSettled([...this.#cleanups, ...[...this.#sessions.values()].map(state => state.detach())])
    await Promise.all([this.bridge.dispose(), this.routing.dispose(), this.panel.dispose(), closing])
  }
}
