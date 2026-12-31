import { DEFAULT_KEY, execute, fileOperation, openSSH, parseTarget, probe, runSSH } from './ssh.js'
import { RemoteTerminal } from './terminal.js'
import { VmServices } from './services.js'

const usage = `融合开发引擎 · 仅当前会话\n` +
  `1. 点击输入框下带状态点的终端图标（悬停显示「Linux 虚拟机」），配置公钥和核对指纹。默认密钥：${DEFAULT_KEY}。需要完全访问会话。\n` +
  `2. /fusionvm bind 用户名@私网IPv4[:端口] [密钥文件名]  绑定为只读，允许读取该账号能访问的文本。\n` +
  `3. /fusionvm check  验证连接；/fusionvm status  查看授权和最近一次检测。\n` +
  `4. /fusionvm enable  允许任意远端命令、写文件、终端和后台服务；/fusionvm readonly  恢复只读。\n` +
  `/fusionvm off  撤销绑定。请勿在对话或命令里输入密码和私钥。`

function checkTerminal(args) {
  if (args.action !== 'open' && args.cwd !== undefined) throw new Error('只有 open 接受 cwd。')
  if (args.action === 'send') {
    if (typeof args.text !== 'string' || args.text.includes('\0') || Buffer.byteLength(args.text) > 8192) {
      throw new Error('send 需要不含 NUL 的 text，最多 8 KiB。')
    }
  } else if (args.text !== undefined || args.submit !== undefined) throw new Error('只有 send 接受 text 和 submit。')
  if (args.waitMs !== undefined && (!Number.isInteger(args.waitMs) || args.waitMs < 0 || args.waitMs > 5000)) {
    throw new Error('waitMs 范围是 0–5000 毫秒。')
  }
}

class Binding {
  constructor(target, launch, onLoss) {
    this.target = target
    this.launch = launch
    this.onLoss = onLoss
    this.services = null
    this.releasing = null
    this.controller = new AbortController()
    this.lastProbe = null
    this.probeFailed = false
    this.enabled = false
    this.terminal = null
    this.active = null
  }

  status() {
    return { bound: true, target: this.target.label, mode: this.enabled ? 'enabled' : 'readonly',
      lastProbe: this.lastProbe, probeFailed: this.probeFailed, terminal: this.terminal?.state ?? 'closed',
      services: this.enabled && this.lastProbe && this.services ? this.services.list() : [], busy: !!(this.active || this.releasing) }
  }

  // An SSH service can fail between tool calls. Invalidate this binding only;
  // a late close from a previous set of jobs must not affect its replacement.
  invalidate() {
    if (this.releasing) return this.releasing
    if (!this.controller.signal.aborted) {
      this.controller.abort()
      this.controller = new AbortController()
    }
    this.enabled = false
    this.lastProbe = null
    this.probeFailed = true
    const terminal = this.terminal, services = this.services
    this.terminal = this.services = null
    this.releasing = Promise.allSettled([terminal?.close(), services?.dispose(), this.onLoss?.(this)])
      .finally(() => { this.releasing = null })
    return this.releasing
  }

  async stop() {
    this.controller.abort()
    this.enabled = false
    const services = this.services
    this.services = null
    await Promise.allSettled([this.active, this.terminal?.close(), services?.dispose(), this.releasing])
  }

  async invoke(name, args, callerSignal) {
    if (this.active || this.releasing) throw new Error('此虚拟机会话正在处理另一项操作。请稍后再试。')
    const signal = AbortSignal.any([this.controller.signal, callerSignal])
    signal.throwIfAborted()
    this.active = this.dispatch(name, args, signal)
    try { return await this.active } finally { this.active = null }
  }

  async dispatch(name, args, signal) {
    const run = (cmd, options) => runSSH(this.target, cmd, { ...options, launch: this.launch })
    if (name === 'vm_connect') {
      this.lastProbe = null
      this.probeFailed = false
      try {
        const verified = await probe(run, this.target, signal)
        if (this.probeFailed) throw new Error('后台服务的 SSH 连接已中断。请重新检测。')
        this.lastProbe = verified
        return this.lastProbe
      } catch (error) {
        const revoked = this.enabled || !!this.terminal
        await this.invalidate()
        if (revoked) throw new Error(`${error.message} 已恢复只读并关闭 SSH 终端，已尝试停止托管服务。修复后请 /fusionvm check，按需 /fusionvm enable。`)
        throw error
      }
    }
    if (!this.lastProbe) throw new Error('请先调用 vm_connect 验证目标。')
    if (name !== 'vm_read' && !this.enabled) throw new Error('只读绑定。仅用户可用 /fusionvm enable 授权远端命令、写入和终端。')
    if (name === 'vm_exec') return execute(run, args, signal)
    if (name === 'vm_service') {
      // An existing SSH supervisor remains controllable if a new shell no
      // longer finds Python on PATH. Only launching a new run requires it.
      if (!this.lastProbe.python3 && ['start', 'restart'].includes(args.action)) {
        throw new Error('启动后台服务需要虚拟机提供 Python 3，普通命令仍可使用 vm_exec。')
      }
      if (!this.services) {
        const manager = new VmServices(this.target, this.launch, () => {
          if (this.services === manager && !this.controller.signal.aborted) void this.invalidate()
        })
        this.services = manager
      }
      const manager = this.services
      try {
        const result = await manager.execute(args, signal)
        if (this.enabled && this.services === manager) return result
      } catch (error) {
        if (this.enabled && this.services === manager) throw error
      }
      throw new Error('虚拟机已断开或授权已失效。请检查连接与远端任务状态，不要盲目重启。')
    }
    if (name === 'vm_read' || name === 'vm_write') return fileOperation(run, name === 'vm_read' ? 'read' : 'write', args, signal)
    if (name !== 'vm_terminal') throw new Error('未知虚拟机操作。')
    checkTerminal(args)
    if (args.action === 'open') {
      if (this.terminal && this.terminal.state !== 'exited') throw new Error('已有终端。请直接 send 或先 close。')
      const terminal = new RemoteTerminal()
      this.terminal = terminal
      try { await terminal.open(this.target, args.cwd, signal, this.launch) }
      catch (error) { this.terminal = null; throw error }
    }
    if (!this.terminal) throw new Error('还没有虚拟机终端。请先 open。')
    const result = await this.terminal.interact(args, signal)
    if (args.action === 'close') this.terminal = null
    return result
  }
}

// Keys are live Agent objects, never caller-supplied session ids. A fork,
// subagent, new session or resumed Agent cannot inherit another binding.
export class FusionBridge {
  #bindings = new Map()
  #disposed = false

  constructor(policy, launch = openSSH) {
    this.policy = policy
    this.launch = launch
  }

  async unbind(agent) {
    const binding = this.#bindings.get(agent)
    if (!binding) return
    this.#bindings.delete(agent)
    await binding.detach()
  }

  async dispose() {
    this.#disposed = true
    await Promise.all([...this.#bindings.keys()].map(agent => this.unbind(agent)))
  }

  current(agent) { return this.#bindings.get(agent) }

  assertAccess(agent) {
    if (this.#disposed || !agent?.session || !agent.ctx) throw new Error('需要活动的 DSH 会话。')
    if (this.policy.resolve({ session: agent.session }).mode !== 'danger-full-access') {
      throw new Error('虚拟机操作需要 DSH 完全访问模式，当前会话未获授权。')
    }
  }

  bind(agent, target, previousProbe = null) {
    this.assertAccess(agent)
    if (this.#bindings.has(agent)) throw new Error('请先 /fusionvm off 撤销旧绑定。')
    const binding = new Binding(target, this.launch, current => {
      if (this.#bindings.get(agent) === current) return this.onLoss?.(agent, current)
    })
    binding.lastProbe = previousProbe
    binding.detach = agent.ctx.effect(() => async () => {
      if (this.#bindings.get(agent) === binding) this.#bindings.delete(agent)
      await binding.stop()
    }, 'fusion-vm.owner')
    this.#bindings.set(agent, binding)
    return binding
  }

  async tool(name, args, { agent, signal }) {
    const binding = this.#bindings.get(agent)
    if (name === 'vm_status' && !binding) return { bound: false, hint: '需要虚拟机时请调用 vm_request 并等待用户连接，不要擅自改到本机执行。' }
    try { this.assertAccess(agent) } catch (error) { await this.unbind(agent); throw error }
    if (!binding) throw new Error('当前会话尚未绑定。请由用户输入 /fusionvm bind 用户名@私网IPv4。')
    if (name === 'vm_status') return binding.status()
    return binding.invoke(name, args, signal)
  }

  async command({ rawInput, agent, signal }) {
    try {
      const [action, ...args] = rawInput.trim().split(/\s+/)
      const ok = text => ({ kind: 'success', text })
      if (!action || action === 'help') return ok(usage)
      if (action !== 'bind' && args.length) throw new Error(usage)
      if (action === 'off') {
        await this.unbind(agent)
        return ok('已撤销本会话的虚拟机绑定并关闭本地 SSH 连接。已启动的远端任务可能继续运行。')
      }
      if (action === 'status') {
        const s = await this.tool('vm_status', {}, { agent, signal })
        if (!s.bound) return ok(`尚未绑定。\n${usage}`)
        const terminal = { running: '运行中', closed: '未打开', closing: '关闭中', exited: '已退出' }[s.terminal]
        const checked = s.lastProbe && new Date(s.lastProbe.checkedAt).toLocaleString('zh-CN', { timeZoneName: 'short' })
        return ok(`${s.target} · ${s.mode === 'enabled' ? '可执行与写入' : '只读'} · 终端${terminal}\n` +
          (checked ? `上次验证成功：${checked}（非实时）。` : '尚未验证成功，请输入 /fusionvm check。'))
      }
      this.assertAccess(agent)
      if (action === 'bind') {
        if (args.length < 1 || args.length > 2) throw new Error(usage)
        const target = parseTarget(...args)
        this.bind(agent, target)
        return ok(`只读绑定：${target.label}，仅限本会话。尚未连接。请用 /fusionvm check 验证。验证后 Agent 可读取该账号有权限访问的文本，结果进入对话。`)
      }
      if (action === 'check') {
        const value = await this.tool('vm_connect', {}, { agent, signal })
        return ok(`连接成功：${value.target} · ${value.os} ${value.arch}。${value.python3 ? '已找到 python3。' : '未找到 python3，文件工具和后台服务暂不可用。'}\n` +
          (this.#bindings.get(agent)?.enabled ? '已允许远端执行与写入。' : '当前只读。需要执行命令或写入时，由你输入 /fusionvm enable。'))
      }
      if (!['enable', 'readonly'].includes(action)) throw new Error(usage)
      const binding = this.#bindings.get(agent)
      if (!binding) throw new Error('请先 /fusionvm bind 绑定虚拟机。')
      if (action === 'readonly') {
        // Replace synchronously: an overlapping `off` must never be undone by
        // a continuation after the old SSH child has finally exited.
        const stopping = this.unbind(agent)
        this.bind(agent, binding.target, binding.lastProbe).probeFailed = binding.probeFailed
        await stopping
        return ok('已恢复只读并关闭 SSH 终端，已尝试停止托管服务。远端任务可能仍在运行。')
      }
      if (!binding.lastProbe || binding.active) throw new Error('请先完成 /fusionvm check，再开启执行权限。')
      binding.enabled = true
      return ok(`已允许当前会话以 ${binding.target.label} 身份执行任意命令、写文件、操作终端和后台服务。/fusionvm readonly 降为只读；/fusionvm off 撤销。`)
    } catch (error) { return { kind: 'error', text: error.message } }
  }
}
