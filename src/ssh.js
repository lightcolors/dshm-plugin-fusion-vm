import { spawn } from 'node:child_process'
import { readFileSync } from 'node:fs'
import { isIPv4 } from 'node:net'
import { homedir } from 'node:os'
import { join } from 'node:path'

export const DEFAULT_KEY = 'dshm_fusion_ed25519'
export const SSH = '/usr/bin/ssh'
const helper = readFileSync(new URL('./files.py', import.meta.url), 'utf8')

// Only the human command parser creates an endpoint. No ssh_config aliases,
// ProxyCommand, arbitrary option strings or agent-supplied hostnames.
export function parseTarget(address, key = DEFAULT_KEY) {
  const match = /^([a-z_][a-z0-9_-]{0,31})@([0-9.]+)(?::([0-9]{1,5}))?$/i.exec(address)
  if (!match || !isIPv4(match[2])) throw new Error('格式：/fusionvm bind 用户名@私网IPv4[:端口] [密钥文件名]')
  const [, user, host, rawPort] = match
  const [a, b] = host.split('.').map(Number)
  if (!(host === '127.0.0.1' || a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168))) {
    throw new Error('只接受私网 IPv4 或已有本机端口映射的 127.0.0.1。')
  }
  const port = Number(rawPort ?? 22)
  if (port < 1 || port > 65535) throw new Error('SSH 端口应为 1–65535。')
  if (!/^[a-z0-9_][a-z0-9_.-]{0,95}$/i.test(key) || key.endsWith('.pub')) {
    throw new Error('只填 ~/.ssh/ 下的私钥文件名，不能填路径、公钥、密码或密钥内容。')
  }
  return Object.freeze({ user, host, port, key, label: `${user}@${host}:${port}` })
}

export function sshArgs(target, command, tty = false, home = process.env.DSHM_SANDBOX_HOME || homedir()) {
  const dir = join(home, '.ssh')
  if (!dir.startsWith('/') || /[\x00-\x1f"%$\\]/.test(dir)) throw new Error('SSH 主目录不可用。')
  const options = [
    'BatchMode=yes', 'ConnectTimeout=7', 'ConnectionAttempts=1',
    'ServerAliveInterval=15', 'ServerAliveCountMax=2',
    'StrictHostKeyChecking=yes', 'HostKeyAlgorithms=ssh-ed25519', 'UpdateHostKeys=no', 'GlobalKnownHostsFile=/dev/null',
    `UserKnownHostsFile="${dir}/known_hosts"`, `IdentityFile="${dir}/${target.key}"`,
    'IdentitiesOnly=yes', 'IdentityAgent=none', 'PreferredAuthentications=publickey',
    'ClearAllForwardings=yes', 'ForwardAgent=no', 'ForwardX11=no',
    'PermitLocalCommand=no', 'EscapeChar=none', 'ControlMaster=no', 'ControlPath=none',
  ]
  return ['-F', '/dev/null', tty ? '-tt' : '-T', ...options.flatMap(o => ['-o', o]),
    '-p', String(target.port), '-l', target.user, '--', target.host, command]
}

export function quote(text) {
  return "'" + text.replaceAll("'", "'\\''") + "'"
}

export function inDirectory(cwd, command) {
  if (cwd === undefined) return command
  if (typeof cwd !== 'string' || !cwd.startsWith('/') || cwd.length > 4096 || /[\0\r\n]/.test(cwd)) {
    throw new Error('cwd 必须是虚拟机中的绝对路径。')
  }
  return `cd ${quote(cwd)} && ${command}`
}

export function openSSH(target, command, tty = false) {
  return spawn(SSH, sshArgs(target, command, tty), {
    shell: false, stdio: ['pipe', 'pipe', 'pipe'],
    env: { HOME: process.env.DSHM_SANDBOX_HOME || homedir(), PATH: '/usr/bin:/bin:/system/bin',
      LC_ALL: 'C', TERM: 'xterm-256color', SSH_ASKPASS_REQUIRE: 'never' },
  })
}

export function sshError(stderr) {
  return Object.assign(classifySSHError(stderr), { sshDisconnected: true })
}

function classifySSHError(stderr) {
  if (/host key verification failed|identification has changed|no .*host key is known/i.test(stderr)) {
    return new Error('SSH 主机密钥未登记或已变化。请先在虚拟机控制台核对 Ed25519 指纹，不要覆盖未知的记录。')
  }
  if (/identity file|load key|no such identity|bad permissions|private key file/i.test(stderr)) {
    return new Error('无法使用指定的 SSH 私钥。请检查密钥文件名、私钥权限和是否需要口令。')
  }
  if (/permission denied/i.test(stderr)) {
    return Object.assign(new Error('SSH 公钥认证失败。请核对用户名、密钥文件名、权限及虚拟机公钥授权。日常登录不支持需要口令的密钥。'), { code: 'FUSION_AUTH' })
  }
  if (/connection refused/i.test(stderr)) return new Error('连接被拒绝。请检查端口和融合开发引擎内的 sshd。')
  if (/timed out|no route|unreachable/i.test(stderr)) return new Error('无法到达虚拟机。请检查虚拟机是否运行、IP 是否变化及网络模式。')
  return new Error('SSH 连接失败或远端返回 255。请用 /fusionvm check 检查连接；不要盲目重试写操作。')
}

export function terminate(child) {
  if (child.exitCode != null || child.signalCode != null) return
  child.kill('SIGTERM')
  const timer = setTimeout(() => {
    if (child.exitCode == null && child.signalCode == null) child.kill('SIGKILL')
  }, 800)
  timer.unref?.()
  child.once('close', () => clearTimeout(timer))
}

// Keep draining both pipes after hitting the cap: SSH must not block on a full pipe.
function capture(stream, cap) {
  const chunks = []
  let size = 0, truncated = false
  stream.on('data', data => {
    const part = Buffer.from(data).subarray(0, cap - size)
    if (part.length) chunks.push(part)
    size += part.length
    if (part.length < data.length) truncated = true
  })
  return () => ({ text: Buffer.concat(chunks).toString('utf8'), truncated })
}

export async function runSSH(target, command, { input = '', timeout = 30000, signal, launch = openSSH, cap = 65536 } = {}) {
  signal?.throwIfAborted()
  const child = launch(target, command)
  const stdout = capture(child.stdout, cap), stderr = capture(child.stderr, 16384)
  return new Promise((resolve, reject) => {
    let failure
    function stop(error) {
      if (failure) return
      failure = error
      terminate(child)
    }
    const abort = () => stop(new Error('已取消 SSH 操作；远端任务可能仍在运行。'))
    const timer = setTimeout(() => stop(new Error('SSH 操作超时，已断开本地连接。请先检查远端结果，再决定是否重试。')), timeout)
    signal?.addEventListener('abort', abort, { once: true })
    child.once('error', e => { failure ??= new Error(`无法启动 OpenSSH：${e.code ?? '未知错误'}`) })
    child.stdin.on('error', e => { if (e.code !== 'EPIPE') stop(new Error('无法发送 SSH 输入。')) })
    child.once('close', (exitCode, exitSignal) => {
      clearTimeout(timer)
      signal?.removeEventListener('abort', abort)
      if (failure) return reject(failure)
      const out = stdout(), err = stderr()
      if (exitCode === 255) return reject(sshError(err.text))
      if (exitCode === null) return reject(new Error(`SSH 意外结束：${exitSignal ?? '未知信号'}`))
      resolve({ exitCode, stdout: out.text, stderr: err.text, truncated: out.truncated || err.truncated })
    })
    child.stdin.end(input)
  })
}

export const PROBE = `printf 'FUSION_HOME:%s\\nFUSION_VM_V1\\n' "$HOME"; uname -s; id -un; uname -m; if command -v python3 >/dev/null; then echo python3; else echo no-python; fi`

export async function probe(run, target, signal) {
  const result = await run(PROBE, { signal, timeout: 12000 })
  const lines = result.stdout.trimEnd().split(/\r?\n/)
  const [marker, os, user, arch, python] = lines.slice(-5)
  if (result.exitCode || marker !== 'FUSION_VM_V1' || os !== 'Linux' || user !== target.user || !/^[\w.-]+$/.test(arch)) {
    throw new Error('SSH 探测未确认目标 Linux 用户。请核对用户名和登录 Shell。')
  }
  const home = /^FUSION_HOME:(\/[^\x00-\x1f\x7f]{0,4095})$/.exec(lines.at(-6))?.[1]
  return { target: target.label, os, user, arch, python3: python === 'python3', ...(home && { home }), checkedAt: new Date().toISOString() }
}

export function execute(run, args, signal) {
  if (!args.command.trim() || args.command.includes('\0') || Buffer.byteLength(args.command) > 32768) throw new Error('请提供非空 Bash 命令，最多 32 KiB，不能含 NUL。')
  const timeout = args.timeoutMs ?? 30000
  if (!Number.isInteger(timeout) || timeout < 1000 || timeout > 300000) throw new Error('timeoutMs 应为 1000–300000 毫秒。')
  const script = inDirectory(args.cwd, `exec /bin/bash --noprofile --norc -c ${quote(args.command)}`)
  return run(script, { timeout, signal })
}

export async function fileOperation(run, op, args, signal) {
  if (!args.path.startsWith('/') || args.path.length > 4096 || /[\0\r\n]/.test(args.path)) throw new Error('请使用虚拟机中的绝对文件路径。')
  if (op === 'write') {
    if (!args.content.isWellFormed() || args.content.includes('\0') || Buffer.byteLength(args.content) > 262144) throw new Error('只支持最多 256 KiB 的 UTF-8 文本，不能含 NUL。')
    if (args.revision !== undefined && !/^[a-f0-9]{64}$/.test(args.revision)) throw new Error('请使用 vm_read 返回的 revision。')
  } else if ((args.offset ?? 0) < 0 || (args.offset ?? 0) > 262144) throw new Error('offset 范围是 0–262144。')
  const result = await run(`exec python3 -I -c ${quote(helper)}`, {
    input: JSON.stringify({ ...args, op }), signal, cap: 131072,
  })
  if (result.exitCode || result.truncated) throw new Error('远端文件助手未完成。请检查虚拟机 python3、目录权限及文件状态。')
  let response
  try { response = JSON.parse(result.stdout) } catch { throw new Error('文件助手响应无效。请检查远端非交互 Shell 是否输出了额外文本。') }
  if (response?.error) throw new Error(String(response.error).slice(0, 512))
  if (!response || response.path !== args.path || !/^[a-f0-9]{64}$/.test(response.revision)) throw new Error('远端文件助手未返回有效版本。')
  return response
}
