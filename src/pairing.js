import childProcess from 'node:child_process'
import { createHash } from 'node:crypto'
import { constants as fs } from 'node:fs'
import { lstat, mkdir, mkdtemp, open, opendir, link, rm, unlink, writeFile, readFile } from 'node:fs/promises'
import { homedir } from 'node:os'
import { join } from 'node:path'
import { DEFAULT_KEY, SSH, parseTarget, quote, sshError } from './ssh.js'

const keygen = '/usr/bin/ssh-keygen'
const keyHeader = Buffer.from('0000000b7373682d6564323535313900000020', 'hex')
const env = { PATH: '/usr/bin:/bin:/system/bin', LC_ALL: 'C', SSH_ASKPASS_REQUIRE: 'never' }

function output(value) {
  if (typeof value === 'string') return value
  if (Buffer.isBuffer(value)) return value.toString('utf8')
  // Missing pipes are not empty pipes: ssh-keygen -F relies on that distinction.
  throw new Error('本机 SSH 工具未返回完整输出，请检查 OpenSSH 后重新检测。')
}

async function run(binary, args, signal, home, extraEnv) {
  signal?.throwIfAborted()
  // HarmonyOS ssh-keygen requires HOME even with an absolute -f argument.
  const options = { env: { ...env, HOME: home, ...extraEnv }, signal, timeout: 12000, killSignal: 'SIGKILL', maxBuffer: 65536, encoding: 'utf8' }
  // Host wrappers may not preserve execFile's custom promisifier. SSH returns
  // 255 for an unknown host; the fingerprint is in the third callback argument,
  // not necessarily on the Error. Never send raw errors or diagnostics to the UI.
  const unavailable = '无法运行本机 SSH 工具，请检查 OpenSSH。'
  const { error, stdout, stderr } = await new Promise(resolve => {
    childProcess.execFile(binary, args, options, (error, stdout, stderr) => resolve({ error, stdout, stderr }))
  }).catch(() => { throw new Error(unavailable) })
  signal?.throwIfAborted()
  if (error?.code === 'ERR_CHILD_PROCESS_STDIO_MAXBUFFER') throw new Error('SSH 工具输出过长，检测已停止。')
  if (error?.killed) throw new Error('SSH 工具超时，请检查虚拟机网络。')
  if (error && (error.signal || !Number.isInteger(error.code) || error.code < 1 || error.code > 255)) {
    throw new Error(unavailable)
  }
  return { code: error?.code ?? 0, stdout: output(stdout ?? error?.stdout), stderr: output(stderr ?? error?.stderr) }
}

function validateTarget(t) {
  const target = parseTarget(`${t.user}@${t.host}:${t.port}`, t.key)
  if (target.host !== t.host || target.user !== t.user || target.port !== t.port || target.key !== t.key) {
    throw new Error('虚拟机地址或密钥名称无效。')
  }
  return target
}

// Accept only a single bare Ed25519 public key, never options, certificates or
// extra lines. Comments from disk are deliberately not copied to the remote.
function parsePublic(line) {
  const match = typeof line === 'string' && /^ssh-ed25519[ \t]+([A-Za-z0-9+/]{68})(?:[ \t]+[^\r\n\0]*)?(?:\r?\n)?$/.exec(line)
  const blob = match && Buffer.from(match[1], 'base64')
  if (!blob || blob.length !== 51 || !blob.subarray(0, 19).equals(keyHeader)) {
    throw new Error('需要单行、有效的 Ed25519 公钥。请检查所选密钥的 .pub 文件。')
  }
  return { base64: match[1], fingerprint: 'SHA256:' + createHash('sha256').update(blob).digest('base64').replace(/=+$/, '') }
}

export function authorizeCommand(publicKey) {
  const { base64 } = parsePublic(publicKey)
  const key = `ssh-ed25519 ${base64}`
  const line = `no-agent-forwarding,no-port-forwarding,no-X11-forwarding ${key} dshm-fusion-vm`
  // A subshell keeps errors and umask local even if pasted into a user's shell.
  // A commented-out key is not an authorization. Keep any existing active
  // restrictions intact; an awk read error must stop instead of appending.
  return `(set -eu; umask 077; d="$HOME/.ssh"; f="$d/authorized_keys"; ` +
    `test -n "$HOME" && test ! -L "$d" && test ! -L "$f" || exit 1; mkdir -p "$d"; chmod 700 "$d"; ` +
    `if [ ! -e "$f" ]; then (set -C; : > "$f"); fi; test -f "$f"; chmod 600 "$f"; ` +
    `seen=$(awk -v k=${quote(base64)} '!/^[[:space:]]*#/ { for (i=1; i<NF; i++) if ($i=="ssh-ed25519" && $(i+1)==k) seen=1 } END { print seen+0 }' "$f"); ` +
    `if [ "$seen" = 0 ]; then printf '\\n%s\\n' ${quote(line)} >> "$f"; fi; ` +
    `echo 'DSHM: public key ready')`
}

function safe(info, label, directory = false, secret = false) {
  if (!(directory ? info.isDirectory() : info.isFile() && info.nlink === 1) ||
      info.uid !== process.geteuid() || (info.mode & (secret ? 0o077 : 0o022)) !== 0) {
    throw new Error(`${label} 类型、属主或权限不安全，请检查链接和访问权限。`)
  }
}

async function check(path, label, directory = false, secret = false) {
  try {
    const info = await lstat(path)
    safe(info, label, directory, secret)
    return info
  } catch (error) {
    if (error.code === 'ENOENT') return null
    if (error.code) throw new Error(`无法检查${label}。`)
    throw error
  }
}

async function generatePair(dir, path) {
  const tmp = await mkdtemp(join(dir, '.fusion-key-'))
  const generated = join(tmp, 'key')
  try {
    const result = await run(keygen, ['-q', '-t', 'ed25519', '-N', '', '-C', 'dshm-fusion-vm', '-f', generated], undefined, tmp)
    if (result.code !== 0) throw new Error('生成密钥失败，请检查 ssh-keygen。')
    // Hard links publish each component without ever replacing an existing key.
    await link(generated, path)
    try { await link(generated + '.pub', path + '.pub') }
    catch (error) {
      const installed = await lstat(path)
      if (installed.ino === (await lstat(generated)).ino) await unlink(path)
      throw error
    }
  } finally { await rm(tmp, { recursive: true, force: true }) }
}

async function probe(target, signal, home, file = '/dev/null', askpass) {
  if (!file.startsWith('/') || /[\x00-\x1f"%$\\]/.test(file)) throw new Error('SSH 临时目录不可用。')
  const options = [
    'HostKeyAlgorithms=ssh-ed25519', 'ConnectTimeout=7', 'ConnectionAttempts=1',
    ...(askpass ? ['BatchMode=no', 'StrictHostKeyChecking=ask'] : ['BatchMode=yes', 'StrictHostKeyChecking=yes']),
    'FingerprintHash=sha256', 'UpdateHostKeys=no', 'VerifyHostKeyDNS=no',
    `UserKnownHostsFile="${file}"`, 'GlobalKnownHostsFile=/dev/null', 'HashKnownHosts=no',
    'IdentityAgent=none', 'IdentityFile=none', 'IdentitiesOnly=yes', 'PreferredAuthentications=none',
    'PasswordAuthentication=no', 'PubkeyAuthentication=no', 'KbdInteractiveAuthentication=no',
    'PermitLocalCommand=no', 'ClearAllForwardings=yes', 'ControlPath=none',
  ]
  const args = ['-v', '-F', '/dev/null', '-N', '-n', '-T', ...options.flatMap(option => ['-o', option]),
    '-l', 'fusion-probe', '-p', String(target.port), '--', target.host]
  const { code, stderr } = await run(SSH, args, signal, home, askpass ? { SSH_ASKPASS: askpass, SSH_ASKPASS_REQUIRE: 'force' } : undefined)
  if (!stderr.trim()) throw new Error('本机 SSH 未返回主机指纹诊断信息，请检查 OpenSSH 后重新检测。')
  const found = [...stderr.matchAll(/^debug1: Server host key: ssh-ed25519 (SHA256:[A-Za-z0-9+/]{43})\r?$/gm)]
  if (code !== 255 || found.length !== 1 || (!askpass && !/^Host key verification failed\.\r?$/m.test(stderr))) {
    const network = /connection refused|timed out|no route|unreachable/i.exec(stderr)
    if (network) throw sshError(network[0])
    throw new Error('未取得 Ed25519 主机密钥。请检查虚拟机的 SSH 服务和端口。')
  }
  return { fingerprint: found[0][1], verified: /^debug1: SSH2_MSG_NEWKEYS sent\r?$/m.test(stderr) }
}

async function serverKey(target, signal, home, expected) {
  if (!expected) return probe(target, signal, home)
  // The HarmonyOS OpenSSH build cannot invoke KnownHostsCommand for an app
  // UID. Instead, supply only the fingerprint the user already confirmed to
  // OpenSSH's own "yes/no/[fingerprint]" prompt, never an unconditional yes.
  const tmp = await mkdtemp(join(home, '.fusion-confirm-'))
  try {
    const askpass = join(tmp, 'confirm')
    const file = join(tmp, 'server.pub')
    await writeFile(askpass, `#!/bin/sh\ncase "$1" in *'${expected}'*) echo '${expected}';; *) echo no;; esac\n`, { mode: 0o700, flag: 'wx' })
    const { fingerprint, verified } = await probe(target, signal, tmp, file, askpass)
    if (fingerprint !== expected) throw new Error('主机指纹已变化，请重新检测并在虚拟机控制台核对。')
    // OpenSSH may write the temporary file before checking the server's
    // signature. Only NEWKEYS means OpenSSH finished verifying the reply.
    if (!verified) throw new Error('本机 OpenSSH 未能验证主机签名，未保存信任。')
    const report = await readFile(file, 'utf8').catch(() => '')
    const [host, type, key, ...rest] = report.trim().split(/\s+/)
    if (host !== hostName(target) || type !== 'ssh-ed25519' || rest.length) throw new Error('本机 OpenSSH 未返回匹配的主机公钥。')
    return parsePublic(`${type} ${key}`)
  } finally { await rm(tmp, { recursive: true, force: true }) }
}

function hostName(target) {
  return target.port === 22 ? target.host : `[${target.host}]:${target.port}`
}

export class Pairing {
  #home
  #directory
  #fetch
  #queue = Promise.resolve()

  constructor({ home = process.env.DSHM_SANDBOX_HOME || homedir(), fetchKey = serverKey } = {}) {
    this.#home = home
    this.#directory = join(home, '.ssh')
    this.#fetch = fetchKey
  }

  #exclusive(action) {
    const job = this.#queue.then(action)
    this.#queue = job.catch(() => {})
    return job
  }

  async #ensureDirectory(create) {
    if (await check(this.#directory, 'SSH 目录', true)) return true
    if (!create) return false
    await mkdir(this.#directory, { mode: 0o700 })
    return true
  }

  // Open the identity picker only on an owner click. List eligible filenames,
  // never private contents, key comments, or any unrelated directory entries.
  async identities() {
    if (!await this.#ensureDirectory(false)) return []
    const names = []
    let checked = 0
    for await (const entry of await opendir(this.#directory)) {
      if (++checked > 512 || names.length >= 64) break
      if (!entry.isFile() || !entry.name.endsWith('.pub')) continue
      try {
        const name = entry.name.slice(0, -4)
        // key() only inspects local metadata and the .pub file. Never dial.
        const candidate = parseTarget('key@127.0.0.1', name)
        if ((await this.key(candidate)).exists) names.push(name)
      } catch { /* Ignore missing, malformed, insecure or unsupported pairs. */ }
    }
    return names.sort()
  }

  async key(target, generate = false) {
    const { key } = validateTarget(target)
    if (generate && key !== DEFAULT_KEY) throw new Error('只能生成插件默认的专用密钥；其他密钥请使用已有文件名。')
    return this.#exclusive(async () => {
      if (!await this.#ensureDirectory(generate)) return { exists: false }
      const path = join(this.#directory, key)
      const priv = await check(path, '私钥', false, true)
      const pub = await check(path + '.pub', '公钥')
      if (!!priv !== !!pub) throw new Error('缺少配对的私钥或 .pub 公钥，不会覆盖已有文件。')
      if (!priv) {
        if (!generate) return { exists: false }
        await generatePair(this.#directory, path)
        if (!await check(path, '私钥', false, true)) throw new Error('专用密钥生成失败。')
      }
      const file = await open(path + '.pub', fs.O_RDONLY | fs.O_NOFOLLOW | fs.O_NONBLOCK)
      try {
        const info = await file.stat()
        safe(info, '公钥')
        if (info.size > 4096) throw new Error('公钥文件过大。')
        const value = parsePublic(await file.readFile({ encoding: 'utf8' }))
        return { exists: true, publicKey: `ssh-ed25519 ${value.base64} dshm-fusion-vm`, fingerprint: value.fingerprint }
      } finally { await file.close() }
    })
  }

  async verifyIdentity(target, fingerprint, signal) {
    // Only OpenSSH opens the private key. Derive its public half without an
    // interactive prompt before installing a public key on another machine.
    const { key } = validateTarget(target)
    const path = join(this.#directory, key)
    if (!await this.#ensureDirectory(false) || !await check(path, '私钥', false, true)) throw new Error('找不到指定的 SSH 密钥。')
    const { code, stdout } = await run(keygen, ['-y', '-P', '', '-f', path], signal, this.#home)
    if (code !== 0) throw new Error('所选密钥无法用于非交互登录，请检查权限或改用无口令的专用密钥。')
    if (parsePublic(stdout).fingerprint !== fingerprint) throw new Error('所选密钥与 .pub 公钥不匹配，未执行授权。')
  }

  async #known(host, fingerprint, signal) {
    const file = join(this.#directory, 'known_hosts')
    if (!await this.#ensureDirectory(false) || !await check(file, '主机信任文件')) return false
    // Use OpenSSH's own matcher, including its hashed host and port support.
    const { code, stdout, stderr } = await run(keygen, ['-F', host, '-f', file], signal, this.#home)
    if (code === 1 && !stdout && !stderr) return false
    if (code !== 0 || stderr) throw new Error('无法确认已有的 SSH 主机信任记录。')
    let trusted = false
    for (const line of stdout.split(/\r?\n/)) {
      if (!line || line.startsWith('#')) continue
      const [pattern, type, raw] = line.trim().split(/\s+/)
      if (pattern.startsWith('@') || type !== 'ssh-ed25519' || parsePublic(`${type} ${raw}`).fingerprint !== fingerprint) {
        throw new Error('此地址已有不同或受限的主机密钥，已停止，未覆盖信任记录。请在虚拟机控制台核实。')
      }
      trusted = true
    }
    return trusted
  }

  async #verify(target, expected, signal) {
    const peer = validateTarget(target)
    const host = hostName(peer)
    signal?.throwIfAborted()
    const report = await this.#fetch(peer, signal, this.#home, expected)
    const { base64, fingerprint } = typeof report === 'string' ? parsePublic(report) : report
    if (expected !== null && fingerprint !== expected) throw new Error('主机指纹已变化，请重新检测并在虚拟机控制台核对。')
    return this.#exclusive(async () => {
      signal?.throwIfAborted()
      let trusted = await this.#known(host, fingerprint, signal)
      if (!trusted && expected !== null) {
        if (parsePublic(`ssh-ed25519 ${base64}`).fingerprint !== expected) throw new Error('无法验证主机公钥。')
        signal?.throwIfAborted()
        await this.#ensureDirectory(true)
        const file = await open(join(this.#directory, 'known_hosts'), fs.O_CREAT | fs.O_WRONLY | fs.O_APPEND | fs.O_NOFOLLOW | fs.O_NONBLOCK, 0o600)
        try {
          safe(await file.stat(), '主机信任文件')
          signal?.throwIfAborted()
          await file.writeFile(`\n${host} ssh-ed25519 ${base64}\n`)
          await file.sync()
        } finally { await file.close() }
        trusted = await this.#known(host, fingerprint, signal)
        if (!trusted) throw new Error('无法验证新保存的主机信任记录。')
      }
      return { fingerprint, trusted }
    })
  }

  async scan(target, signal) { return this.#verify(target, null, signal) }

  async trust(target, fingerprint, signal) {
    if (typeof fingerprint !== 'string' || !/^SHA256:[A-Za-z0-9+/]{43}$/.test(fingerprint)) throw new Error('请先核对完整的 SHA256 主机指纹。')
    return this.#verify(target, fingerprint, signal)
  }
}
