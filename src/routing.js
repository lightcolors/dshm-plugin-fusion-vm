import { posix as path } from 'node:path'

function checkPath(value) {
  if (typeof value !== 'string' || !value.trim() || /[\p{Cc}\p{Cs}\p{Zl}\p{Zp}\p{Bidi_Control}]/u.test(value) || Buffer.byteLength(value) > 4096) {
    throw new Error('目录必须是非空路径，不含控制字符，最多 4096 字节。')
  }
  return value
}

function projectRoot(value) {
  const root = checkPath(value).replace(/\/$/, '')
  if (!path.isAbsolute(root) || root === '/' || path.resolve(root) !== root) {
    throw new Error('映射根须为规范的项目绝对路径，不能是 /。')
  }
  return root
}

function roots(mapping) {
  return { localRoot: projectRoot(mapping?.localRoot), remoteRoot: projectRoot(mapping?.remoteRoot) }
}

// Lexical workdir mapping only. No host I/O, file synchronization, command rewriting
// or sandbox: the authorized remote account can still follow links and run `cd`.
export function mapDirectory(mapping, workdir = '.') {
  const { localRoot, remoteRoot } = roots(mapping)
  let suffix = checkPath(workdir)
  if (path.isAbsolute(workdir)) {
    const matches = [...new Set([localRoot, remoteRoot])].filter(root => workdir === root || workdir.startsWith(`${root}/`))
    if (matches.length !== 1) throw new Error('workdir 超出映射范围或绝对路径含义不明确，请使用项目内相对路径。')
    suffix = workdir.slice(matches[0].length + 1)
  }
  // Normalize *after* removing the root, so leaving and then re-entering it
  // (e.g. ../same-project) is rejected rather than silently canonicalized.
  const relative = path.normalize(suffix)
  if (path.isAbsolute(relative) || relative === '..' || relative.startsWith('../') || /^[A-Za-z]:[\\/]|\\/u.test(suffix)) {
    throw new Error('workdir 必须是映射项目内的 POSIX 路径。')
  }
  return checkPath(path.resolve(remoteRoot, relative))
}

const properties = {
  description: { type: 'string', description: '简要说明这条 Linux 命令的用途。' },
  command: { type: 'string', description: '原样发送到 Linux Bash，最多 32 KiB；不要放入凭据。' },
  workdir: { type: 'string', description: '映射项目内的相对目录或绝对目录；默认项目根。' },
  timeoutMs: { type: 'integer', description: '1000–300000 毫秒，默认 30000。超时不保证远端任务已停止。' },
}

function request(mapping, args) {
  if (!args || typeof args !== 'object' || Array.isArray(args) || Object.keys(args).some(key => !Object.hasOwn(properties, key))) {
    throw new Error('Linux bash 仅支持前台执行，不接受后台、权限提升、指定主机或其他额外参数。')
  }
  if (!Object.hasOwn(args, 'description') || typeof args.description !== 'string' || !args.description.trim()) {
    throw new Error('请提供非空的命令说明 description。')
  }
  const { command, timeoutMs, workdir } = args
  if (!Object.hasOwn(args, 'command') || typeof command !== 'string' || !command.trim() || /[\0\p{Cs}]/u.test(command) || Buffer.byteLength(command) > 32768) {
    throw new Error('请提供有效的非空 Bash 命令，不能含 NUL，最多 32 KiB。')
  }
  if (timeoutMs !== undefined && (!Number.isInteger(timeoutMs) || timeoutMs < 1000 || timeoutMs > 300000)) {
    throw new Error('timeoutMs 应为 1000–300000 毫秒。')
  }
  return { command, cwd: mapDirectory(mapping, workdir), ...(timeoutMs === undefined ? {} : { timeoutMs }) }
}

function foreground({ cwd, timeoutMs = 30000 }, { exitCode, stdout, stderr, truncated }) {
  // The SSH bridge reports one shared truncation bit, not spill files.
  return {
    kind: 'foreground', cwd, exitCode, signal: null, timedOut: false, aborted: false, timeoutMs,
    stdout: { text: stdout, truncated }, stderr: { text: stderr, truncated },
  }
}

function render(_args, value) {
  const lines = [`[Fusion Linux · ${value.cwd}]`]
  if (value.stdout.text) lines.push(value.stdout.text)
  if (value.stderr.text) lines.push('[stderr]', value.stderr.text)
  if (value.stdout.truncated || value.stderr.truncated) lines.push('[输出已截断]')
  lines.push(`[exit code: ${value.exitCode}]`)
  return [{ type: 'text', text: lines.join('\n') }]
}

function checkSession(ctx, agent, mapping) {
  if (ctx.sandboxPolicy.resolve({ session: agent.session }).mode !== 'danger-full-access') {
    throw new Error('Linux bash 需要当前会话的完全访问权限。')
  }
  const hosts = ctx.get('execHostPolicy')?.allowedHosts(agent.session)
  if (ctx.workingDirectory.host(agent.session) !== undefined || (hosts && (hosts.length !== 1 || hosts[0].kind !== 'local'))) {
    throw new Error('当前会话启用了其他执行主机，不能叠加 Linux bash。')
  }
  if (projectRoot(ctx.workingDirectory.get(agent.session)) !== mapping.localRoot) {
    throw new Error('当前工作区与映射不一致，请由用户重新确认目录。')
  }
}

// No model-callable mode setter. The owner invokes enable/disable only from a
// user action; a failed SSH request never removes the route or invokes local bash.
export class LinuxRouting {
  #routes = new Map()
  #disposed = false
  #ctx

  constructor(ctx) {
    this.#ctx = ctx
    ctx.effect(() => () => this.dispose(), 'fusion-vm.routing')
  }

  active(agent) { return this.#routes.has(agent) }

  async enable(agent, mapping, run) {
    if (this.#disposed || !agent?.session || !agent.ctx || typeof run !== 'function') throw new Error('需要活动会话和 Linux 执行器。')
    if (this.active(agent)) throw new Error('Linux bash 已开启；请先由用户切回本机。')
    const approved = roots(mapping)
    const ctx = this.#ctx
    checkSession(ctx, agent, approved)
    const tools = ctx.tools
    const original = tools.getRegistration('bash', agent)
    const remote = tools.getRegistration('vm_exec', agent)
    const globalBash = tools.getRegistration('bash')
    if (!original || !remote || remote !== tools.getRegistration('vm_exec') || !tools.get('bash', agent) || tools.get('vm_exec', agent) !== remote) {
      throw new Error('当前会话必须允许直接使用 bash 和 vm_exec；不支持被限制的工具或程序调用模式。')
    }

    const routes = this.#routes
    const route = { controller: new AbortController() }
    let inspectingInherited = false
    const definition = {
      name: 'bash', host: 'independent', timeoutMs: 310000,
      description: '仅本会话的 bash 在 Fusion Linux 前台执行。只映射 workdir，不改命令内路径、不同步文件，其他工具不变。断线不回退本机。',
      parameters: { type: 'object', properties, required: ['description', 'command'], additionalProperties: false },
      output: { schema: { type: 'object', additionalProperties: true }, render },
      presentCall(args) {
        if (typeof args?.command !== 'string' || typeof args.description !== 'string') return
        return { card: 'terminal', title: args.command, description: `Fusion Linux · ${args.description}` }
      },
      async execute(args, exec) {
        if (exec?.agent !== agent || routes.get(agent) !== route || exec.host !== undefined || exec.parent !== undefined) {
          throw new Error('Linux bash 路由已失效，或调用不属于当前会话。')
        }
        checkSession(ctx, agent, approved)
        const input = Object.freeze(request(approved, args))
        // Own entries normally supersede inherited restrictions. Inspect the
        // original view synchronously, with no unregister/re-register window.
        inspectingInherited = true
        try {
          if (tools.getRegistration('bash', agent) !== original) throw new Error('原 bash 已被禁用或替换。')
        } finally { inspectingInherited = false }
        if (tools.get('bash', agent) !== definition || tools.get('vm_exec', agent) !== remote) {
          throw new Error('Linux bash 或 vm_exec 的授权已变化。')
        }
        const denial = tools.checkGuards({ ...exec, name: 'vm_exec', definition: remote, arguments: input })
        if (denial) throw new Error(denial.reason)
        const signal = AbortSignal.any([exec.signal, route.controller.signal])
        signal.throwIfAborted()
        const result = await run(input, { ...exec, signal })
        signal.throwIfAborted()
        return foreground(input, result)
      },
    }

    // A scoped register() is also inherited by child scopes. An inclusion can
    // instead answer only the exact owner (and the registry's name inventory).
    const offered = viewer => !inspectingInherited && (viewer === undefined || viewer === agent)
    route.detach = agent.ctx.effect(function* () {
      yield agent.ctx.get('tools').include({
        get: (name, viewer) => name === 'bash' && offered(viewer) ? definition : undefined,
        getAll: viewer => offered(viewer) ? [definition] : [],
      })
      yield () => {
        if (routes.get(agent) === route) routes.delete(agent)
        route.controller.abort(new Error('用户已关闭此 Linux bash 路由。'))
      }
      if (tools.getRegistration('bash') !== globalBash || tools.get('bash', agent) !== definition) {
        throw new Error('无法为该会话单独切换 bash，已取消。')
      }
      routes.set(agent, route)
    }, 'fusion-vm.linux-bash')
  }

  async disable(agent) { await this.#routes.get(agent)?.detach() }

  async dispose() {
    this.#disposed = true
    await Promise.all([...this.#routes.keys()].map(agent => this.disable(agent)))
  }
}
