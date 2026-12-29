import { randomUUID } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { StringDecoder } from 'node:string_decoder'
import { stripVTControlCharacters } from 'node:util'
import { openSSH, quote, sshError, terminate } from './ssh.js'

const supervisor = `exec python3 -I -c ${quote(readFileSync(new URL('./supervisor.py', import.meta.url), 'utf8'))}`
const MAX_ACTIVE = 4, MAX_HISTORY = 16, TAIL = 65536
const START_MS = 12000, STOP_MS = 5000
const ended = new Set(['stopped', 'exited', 'failed'])
const fields = {
  start: ['name', 'command', 'cwd'], list: [], status: ['id'], stop: ['id'], restart: ['id'], logs: ['id', 'maxChars'],
}

// The host calls this before directory mapping; execute() rechecks afterwards.
export function validateService(args) {
  if (!args || typeof args !== 'object' || Array.isArray(args) || !Object.hasOwn(args, 'action') ||
      typeof args.action !== 'string' || !Object.hasOwn(fields, args.action) ||
      Object.keys(args).some(key => key !== 'action' && !fields[args.action].includes(key))) {
    throw new Error('后台服务操作或参数不受支持。')
  }
  const { action, name, command, cwd, id, maxChars } = args
  if (action === 'start') {
    if (!Object.hasOwn(args, 'name') || typeof name !== 'string' || !/^[a-zA-Z0-9\p{Script=Han}_.-]{1,64}$/u.test(name)) {
      throw new Error('服务名限 1–64 个中英文、数字、点、横线或下划线。')
    }
    if (!Object.hasOwn(args, 'command') || typeof command !== 'string' || !command.trim() ||
        /[\0\p{Cs}]/u.test(command) || Buffer.byteLength(command) > 32768) {
      throw new Error('请提供非空 Bash 命令，最多 32 KiB，不能含 NUL。')
    }
    if (cwd !== undefined && (typeof cwd !== 'string' || !cwd.trim() || Buffer.byteLength(cwd) > 4096 ||
        /[\p{Cc}\p{Cs}\p{Zl}\p{Zp}\p{Bidi_Control}]/u.test(cwd))) throw new Error('cwd 应为有效目录，最多 4096 字节。')
  } else if (action !== 'list') {
    if (!Object.hasOwn(args, 'id') || typeof id !== 'string' || !/^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/.test(id)) {
      throw new Error('请使用本会话返回的服务 id，不接受进程号。')
    }
    if (maxChars !== undefined && (!Number.isInteger(maxChars) || maxChars < 1 || maxChars > 32768)) {
      throw new Error('maxChars 范围是 1–32768。')
    }
  }
  return args
}

function logs({ info, tail, dropped }, maxChars = 4096) {
  const clean = stripVTControlCharacters(tail.toWellFormed()).replaceAll('\r\n', '\n')
    .replace(/[\x00-\x08\x0b-\x1f\x7f-\x9f\p{Bidi_Control}]/gu, '')
  const chars = [...clean]
  return { id: info.id, text: chars.slice(-maxChars).join(''), truncated: dropped || chars.length > maxChars }
}

// One non-PTY SSH child per run. Business output is framed by the supervisor,
// never interpreted as protocol or mixed with local SSH diagnostics.
function monitor(record, child, onClose) {
  const { info } = record
  const ready = Promise.withResolvers(), done = Promise.withResolvers()
  const decoder = new StringDecoder('utf8')
  let pending = '', diagnostic = '', started = false, final, invalid = false, forced = false, closed = false
  let timer = setTimeout(force, START_MS)

  function append(chunk) {
    record.tail += chunk
    if (record.tail.length > TAIL) {
      record.tail = record.tail.slice(-TAIL)
      record.dropped = true
    }
  }

  function close(code, signal) {
    if (closed) return
    closed = true
    clearTimeout(timer)
    append(decoder.end())
    record.stop = null
    const disconnected = !forced && (code === 255 || !!signal)
    const confirmed = !forced && !invalid && !pending && code === 0
    if (confirmed && final?.event === 'exit') {
      info.exitCode = final.exitCode
      info.state = final.stopped ? 'stopped' : final.exitCode === 0 ? 'exited' : 'failed'
    } else if (confirmed && final?.event === 'failed') {
      info.state = 'failed'
      info.message = '未能启动服务，请检查虚拟机中的目录和 Bash。'
    } else {
      info.state = 'unknown'
      const reason = code === 255 ? sshError(diagnostic).message : forced ? '等待监护程序超时。' : '未收到可靠的监护结果。'
      info.message = `${reason} 远端进程可能仍在运行；请人工核实，勿直接重启。`
    }
    done.resolve()
    ready.resolve()
    onClose(disconnected)
  }

  function force() {
    if (closed || forced) return
    forced = true
    clearTimeout(timer)
    timer = setTimeout(close, 1200) // terminate escalates locally after 800ms
    try { child.stdin.end() } catch {}
    try { terminate(child) } catch {}
  }

  function stop() {
    if (!closed && !forced && info.state !== 'stopping') {
      info.state = 'stopping'
      clearTimeout(timer)
      timer = setTimeout(force, STOP_MS)
      try { child.stdin.end() } catch { force() }
    }
    return done.promise
  }

  function frame(line) {
    if (final || line.length > 16384) return false
    const msg = JSON.parse(line)
    if (msg.event === 'started' && !started) {
      started = true
      if (info.state === 'starting') {
        clearTimeout(timer)
        info.state = 'running'
        ready.resolve()
      }
    } else if (msg.event === 'log' && started && typeof msg.data === 'string' && /^[a-zA-Z0-9+/]+={0,2}$/.test(msg.data)) {
      append(decoder.write(Buffer.from(msg.data, 'base64')))
    } else if ((msg.event === 'exit' && started && typeof msg.stopped === 'boolean' && Number.isInteger(msg.exitCode) &&
        msg.exitCode >= -127 && msg.exitCode <= 255) || (msg.event === 'failed' && !started) || msg.event === 'unknown') {
      final = msg
      if (info.state !== 'stopping') {
        clearTimeout(timer)
        timer = setTimeout(force, STOP_MS)
      }
    } else return false
    return true
  }

  record.stop = stop
  child.once('close', close)
  child.once('error', () => { void stop() })
  child.stdin.on('error', () => { void stop() })
  child.stderr.on('error', () => { void stop() })
  child.stderr.setEncoding('utf8').on('data', chunk => { diagnostic = (diagnostic + chunk).slice(-4096) })
  child.stdout.on('error', () => { void stop() })
  child.stdout.once('end', () => { if (!final) void stop() })
  child.stdout.setEncoding('utf8').on('data', chunk => {
    if (closed || invalid || forced) return
    const lines = (pending + chunk).split('\n')
    pending = lines.pop()
    try { invalid = pending.length > 16384 || !lines.every(frame) } catch { invalid = true }
    if (invalid) void stop()
  })
  try { child.stdin.write(record.input) } catch { void stop() }
  return ready.promise
}

export class VmServices {
  #records = new Map()
  #history = []
  #target
  #launch
  #onDisconnect
  #disposing

  constructor(target, launch = openSSH, onDisconnect) {
    this.#target = target
    this.#launch = launch
    this.#onDisconnect = onDisconnect
  }

  list() { return [...this.#records.values()].map(({ info }) => ({ ...info })) }

  #closed({ info }, disconnected) {
    if (ended.has(info.state)) {
      info.endedAt = new Date(Math.max(Date.now(), Date.parse(info.startedAt))).toISOString()
      this.#history.push(info.id)
      if (this.#history.length > MAX_HISTORY) this.#records.delete(this.#history.shift())
    }
    if (disconnected && !this.#disposing && this.#onDisconnect) {
      // Binding teardown may itself await this operation. Never await it here.
      const notify = this.#onDisconnect
      this.#onDisconnect = null
      try { Promise.resolve(notify()).catch(() => {}) } catch {}
    }
  }

  async #start(id, name, input, signal) {
    if (this.#disposing) throw new Error('本会话的服务管理器已关闭。')
    const active = this.list().filter(item => !ended.has(item.state))
    if (active.some(item => item.name === name)) throw new Error('已有同名服务运行中或状态未知，请先确认退出。')
    if (active.length >= MAX_ACTIVE) throw new Error(`本会话最多同时运行 ${MAX_ACTIVE} 个服务（含状态未知）。`)
    // The owner UI uses (id, startedAt) as an optimistic concurrency check.
    // Keep it distinct even on a very fast restart or a clock adjustment.
    const previous = this.#records.get(id)?.info.startedAt
    const at = previous ? Math.max(Date.now(), Date.parse(previous) + 1) : Date.now()
    const info = { id, name, state: 'starting', startedAt: new Date(at).toISOString() }
    const record = { info, input, tail: '', dropped: false }
    this.#history = this.#history.filter(old => old !== id)
    this.#records.set(id, record)
    let child
    try { child = this.#launch(this.#target, supervisor) } catch {
      info.state = 'failed'
      info.message = '本机未能启动 OpenSSH。'
      this.#closed(record, false)
      return { ...info }
    }
    const ready = monitor(record, child, disconnected => this.#closed(record, disconnected))
    const abort = () => { void record.stop?.() }
    signal?.addEventListener('abort', abort, { once: true })
    if (signal?.aborted) abort()
    try {
      await ready
      signal?.throwIfAborted()
      return { ...info }
    } finally { signal?.removeEventListener('abort', abort) }
  }

  async execute(args, signal) {
    signal?.throwIfAborted()
    if (this.#disposing) throw new Error('本会话的服务管理器已关闭。')
    const { action, name, command, cwd, id, maxChars } = validateService(args)
    if (action === 'list') return { services: this.list() }
    if (action === 'start') {
      if (cwd !== undefined && !cwd.startsWith('/')) throw new Error('cwd 必须已映射为虚拟机绝对目录。')
      return this.#start(randomUUID(), name, JSON.stringify({ command, cwd }) + '\n', signal)
    }
    const record = this.#records.get(id)
    if (!record) throw new Error('本会话中没有此服务记录。')
    const { info } = record
    if (action === 'status') return { ...info }
    if (action === 'logs') return logs(record, maxChars)
    if (info.state === 'unknown') throw new Error('服务状态未知，无法安全停止或重启。请先人工核实。')
    if (action === 'restart' && ['starting', 'stopping'].includes(info.state)) throw new Error('服务正在切换状态，请稍后再试。')
    if (record.stop) await record.stop()
    signal?.throwIfAborted()
    if (action === 'stop' || !ended.has(info.state)) return { ...info }
    if (this.#records.get(id) !== record) throw new Error('原服务记录已变更，未重启。')
    return this.#start(id, info.name, record.input, signal)
  }

  dispose() {
    this.#onDisconnect = null
    this.#disposing ??= Promise.allSettled([...this.#records.values()].map(record => record.stop?.())).then(() => {
      this.#records.clear()
      this.#history = []
    })
    return this.#disposing
  }
}
