import { existsSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { homedir, tmpdir } from 'node:os'
import { join } from 'node:path'
import { setTimeout as delay } from 'node:timers/promises'
import { SSH, inDirectory, parseTarget, quote, sshArgs } from './ssh.js'

const startupFailure = '原生终端未能安全启动 SSH。请关闭该终端，检查系统 zsh 和 DSHM 终端支持；首次配对也可使用手动授权。'
const busy = '已有融合终端正在运行或启动，请先关闭它。'
const mode = 'danger-full-access'
const create = (path, content = '') => writeFileSync(path, content, { mode: 0o600, flag: 'wx' })

function argsFor(target, cwd, authorize) {
  if (authorize === undefined) {
    if (cwd !== undefined && /[\p{Cc}\p{Cs}]/u.test(cwd)) throw new Error('远程目录不能包含控制字符。')
    return sshArgs(target, inDirectory(cwd, 'exec /bin/bash --noprofile --norc -i'), true)
  }
  // Only the owner flow supplies pairing.authorizeCommand. No endpoint accepts a command or password.
  if (typeof authorize !== 'string' || !authorize.trim() || /[\p{Cc}\p{Cs}]/u.test(authorize) || Buffer.byteLength(authorize) > 8192) {
    throw new Error('授权命令无效。')
  }
  const args = sshArgs(target, authorize, false).map(arg => {
    if (arg === 'BatchMode=yes') return 'BatchMode=no'
    if (arg === 'PreferredAuthentications=publickey') return 'PreferredAuthentications=password'
    return arg
  })
  // Ignore stdin, even after authentication. OpenSSH prompts once via the controlling tty, not an askpass helper.
  return ['-n', '-o', 'NumberOfPasswordPrompts=1', '-o', 'PasswordAuthentication=yes',
    '-o', 'KbdInteractiveAuthentication=no', '-o', 'PubkeyAuthentication=no', ...args]
}

function supported(shell) {
  return (shell?.path === '/usr/bin/zsh' || shell?.path === '/bin/zsh') &&
    shell.args?.length === 1 && shell.args[0] === '-i'
}

// DSH 0.4 can only launch a discovered interactive shell. Its zsh activity integration sources
// $ZDOTDIR/.zshenv before the first prompt. Run a noninteractive gate and immediately exit;
// never type into the PTY, read its output, or leave a local command loop behind SSH.
function prepare(slot, args, policy, limits) {
  const dir = slot.dir = mkdtempSync(join(tmpdir(), 'fusion-pty-'))
  const stty = process.env.DSHM_SANDBOX_HOME
    ? `${quote(join(process.env.DSHM_SANDBOX_HOME, 'bin/busybox'))} stty` : '/usr/bin/stty'
  const gate = [
    "trap 'exit 125' HUP INT TERM QUIT TSTP", 'umask 077',
    ...(slot.authorizing ? [`${stty} -echo || exit 125`] : []),
    `: > ${quote(join(dir, 'ready'))} || exit 125`,
    'i=0', `while [ ! -f ${quote(join(dir, 'go'))} ]; do`,
    '  i=$((i + 1)); [ "$i" -lt 200 ] || exit 125', '  /system/bin/sleep 0.03 || exit 125', 'done',
    `: > ${quote(join(dir, 'started'))} || exit 125`,
    `exec ${SSH} "$@"`, 'exit 125',
  ].join('\n')
  const argv = ['/system/bin/env', '-i', `HOME=${process.env.DSHM_SANDBOX_HOME || homedir()}`, 'PATH=/usr/bin:/bin:/system/bin', 'LC_ALL=C',
    'TERM=xterm-256color', 'SSH_ASKPASS_REQUIRE=never', '/system/bin/sh', '-c', gate, 'fusion-ssh', ...args]
  create(join(dir, '.zshenv'), [
    // HarmonyOS zsh can itself die on exec under a PTY. Wait with job control disabled instead;
    // the noninteractive gate execs SSH and zsh always exits without starting its input loop.
    "trap 'exit 125' HUP INT TERM QUIT", 'unsetopt MONITOR RCS GLOBAL_RCS BANG_HIST ZLE',
    argv.map(quote).join(' '), 'builtin exit $?', '',
  ].join('\n'))
  return {
    title: `Fusion ${slot.authorizing ? '· 授权' : 'Linux'} · ${slot.target.label}`,
    cwd: '/', cols: Math.min(100, limits.maxCols), rows: Math.min(30, limits.maxRows),
    policy, preferredShells: ['zsh'],
    env: {
      HOME: dir, ZDOTDIR: dir, HISTFILE: '/dev/null', HISTSIZE: '0', SAVEHIST: '0',
      ENV: '/dev/null', BASH_ENV: '/dev/null', INPUTRC: '/dev/null', PROMPT_COMMAND: '',
      SSH_ASKPASS_REQUIRE: 'never', PS1: '[Fusion: do not type here] ',
    },
  }
}

async function marker(dir, name, handle, signal) {
  const path = join(dir, name)
  for (let n = 0; n < 160; n++) {
    signal.throwIfAborted()
    if (existsSync(path)) return
    if (handle.info.state !== 'running') break
    await delay(20, undefined, { signal })
  }
  throw new Error(startupFailure)
}

function cleanup(slot) {
  if (!slot.dir) return
  // Only the private directory returned by mkdtempSync above; never a workspace or a caller-supplied path.
  rmSync(slot.dir, { recursive: true, force: true })
  slot.dir = undefined
}

export class NativePanel {
  #ctx
  #sessions = new Map()
  #unguard
  #disposed = false

  constructor(ctx) {
    this.#ctx = ctx
    // Released terminals are otherwise readable by the built-in user_terminal_read tool, even after exit.
    this.#unguard = ctx.tools?.guard?.(exec => {
      if (exec.name !== 'user_terminal_read') return
      for (const [owner, slot] of this.#sessions) {
        if (owner.id === exec.agent?.id && (!slot.id || exec.arguments?.id === slot.id)) return '融合终端仅供用户本人查看。'
      }
    })
  }

  #check(agent, signal) {
    signal.throwIfAborted()
    if (this.#disposed || !agent?.session || agent.id !== agent.session.id) throw new Error('需要有效的当前会话。')
    if (!this.#unguard) throw new Error('缺少原生终端隐私保护，无法打开融合终端。')
    const policy = this.#ctx.sandboxPolicy.resolve({ session: agent.session })
    if (policy.mode !== mode) throw new Error('原生 SSH 终端需要当前会话的完全访问权限。')
    const workspace = agent.ctx?.get?.('workingDirectory') ?? this.#ctx.get('workingDirectory')
    const allowed = this.#ctx.get('execHostPolicy')?.allowedHosts(agent.session)
    if (!workspace?.host || workspace.host(agent.session) !== undefined || (allowed && !allowed.some(host => host.kind === 'local'))) {
      throw new Error('请先切回本机工作区，不能从其他远程主机启动 SSH。')
    }
    return policy
  }

  async open(agent, target, { cwd, authorize, signal = new AbortController().signal } = {}) {
    this.#check(agent, signal)
    const controller = this.#ctx.get('terminalController')
    if (!controller?.openForAgent || !controller.shells || !controller.list || !controller.close || !controller.environment) {
      throw new Error('当前没有可用的 DSH 原生终端服务；首次配对可使用手动授权。')
    }
    const endpoint = parseTarget(target.label, target.key)
    const args = argsFor(endpoint, cwd, authorize)
    if (this.status(agent).open) throw new Error(busy)
    if (this.#sessions.has(agent)) await this.close(agent)
    this.#check(agent, signal)
    if (this.#sessions.has(agent)) throw new Error(busy)
    const slot = { controller, target: endpoint, authorizing: authorize !== undefined, stop: new AbortController() }
    this.#sessions.set(agent, slot)
    slot.startup = this.#launch(agent, slot, args, AbortSignal.any([signal, slot.stop.signal]))
    try { return await slot.startup } catch (error) {
      await this.#end(agent, slot)
      throw error
    }
  }

  async #launch(agent, slot, args, signal) {
    const { controller } = slot
    try {
      const shells = await controller.shells(agent, signal)
      const selected = shells.find(shell => /(?:^|\/)zsh(?:\.exe)?$/i.test(shell.path))
      if (!supported(selected)) throw new Error(startupFailure)
      const request = prepare(slot, args, this.#check(agent, signal), controller.environment(agent, signal))
      const handle = await controller.openForAgent(agent, request, signal)
      slot.id = handle.id
      const { info } = handle
      if (!slot.id || info.id !== slot.id || info.origin !== 'agent' || info.control !== 'agent' ||
          info.state !== 'running' || info.sandboxMode !== mode || !supported(info.shell)) throw new Error(startupFailure)
      // The launcher cannot proceed until echo is off (pairing only) and the session still owns the tab.
      await marker(slot.dir, 'ready', handle, signal)
      this.#check(agent, signal)
      if (handle.info.control !== 'agent' || handle.info.state !== 'running') throw new Error(startupFailure)
      handle.release()
      if (handle.info.control !== 'user' || !handle.info.agentReleased) throw new Error(startupFailure)
      this.#check(agent, signal)
      create(join(slot.dir, 'go'))
      await marker(slot.dir, 'started', handle, signal)
      this.#check(agent, signal)
      cleanup(slot)
      slot.started = true
      return { id: slot.id, authorizing: slot.authorizing }
    } catch (error) {
      signal.throwIfAborted()
      if (error?.code === 'terminal/limit-reached') throw new Error('原生终端数量已达上限，请先关闭不用的终端。')
      throw new Error(startupFailure)
    }
  }

  status(agent) {
    const slot = this.#sessions.get(agent)
    if (!slot) return { open: false }
    const summary = { open: true, id: slot.id, authorizing: slot.authorizing }
    if (!slot.started || slot.closing) return { ...summary, state: slot.closing ? 'closing' : 'starting' }
    try {
      const info = slot.controller.list(agent.id).find(item => item.id === slot.id)
      if (!info) return { open: false }
      return { ...summary, open: info.state === 'running', state: info.state, exitCode: info.exitCode }
    } catch { return { ...summary, state: 'unknown' } }
  }

  async #end(agent, slot) {
    if (slot.closing) return slot.closing
    slot.closing = (async () => {
      try {
        // AgentTerminal.close refuses user-controlled handles. The owner controller closes by Session and id.
        if (slot.id) await slot.controller.close(agent, slot.id)
        cleanup(slot)
        if (this.#sessions.get(agent) === slot) this.#sessions.delete(agent)
      } catch {
        throw new Error('终端关闭未完成，请在侧栏关闭融合终端后重试。')
      }
    })()
    try { await slot.closing } finally { slot.closing = undefined }
  }

  async close(agent) {
    const slot = this.#sessions.get(agent)
    if (!slot) return
    slot.stop.abort()
    await slot.startup.catch(() => {})
    if (this.#sessions.get(agent) === slot) await this.#end(agent, slot)
  }

  async dispose() {
    this.#disposed = true
    const results = await Promise.allSettled([...this.#sessions.keys()].map(agent => this.close(agent)))
    const failed = results.find(result => result.status === 'rejected')
    if (failed) throw failed.reason
    this.#unguard?.()
    this.#unguard = undefined
  }
}
