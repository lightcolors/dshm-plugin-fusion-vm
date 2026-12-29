import { randomUUID } from 'node:crypto'

export const REQUEST_MS = 180000
const WATCH_MS = 20000
const DISMISS_MS = 30000
const messages = {
  declined: '用户已取消连接请求。请停止依赖虚拟机的步骤，等待用户指示，不要反复请求或改在本机执行。',
  timeout: '等待连接超时。请告知用户在本会话打开虚拟机面板，连接并按需授权。不要跳过该步骤。',
  disconnected: '连接或权限已撤销。操作未执行，请等待用户重新连接。',
  changed: '会话或工作目录已改变，请重新核对目标。未执行原操作。',
  unavailable: '当前没有可用的主会话连接面板。请用户打开原会话，在虚拟机面板连接后再继续。',
  pending: '本会话已有其他连接请求，请等待用户处理后再继续。',
}

export function waitingResult(outcome) {
  return { ready: false, executed: false, outcome, message: messages[outcome] || messages.unavailable }
}

export function requestOptions({ mode = 'execute', reason = '' }) {
  if (mode !== 'execute' && mode !== 'read') throw new Error('只能请求只读或执行权限。')
  if (typeof reason !== 'string' || !reason.isWellFormed() || reason.length > 240 || [...reason].length > 120 ||
      /[\p{Cc}\p{Zl}\p{Zp}\p{Bidi_Control}]/u.test(reason)) throw new Error('请用不含敏感信息的单行文本说明用途，最多 120 个字符。')
  return { mode, reason: reason.trim() }
}

// A request is only an invitation to use the existing owner UI. It never
// contains tool arguments, connection details, an action token or a resolver
// accessible to the Client. Only Host state can finish it as ready.
export class ConnectionRequests {
  #active = new Map()
  #watchers = new Map()
  #cooldown = new WeakMap()
  #closed = false

  constructor({ timeout = REQUEST_MS, watchMs = WATCH_MS } = {}) {
    this.timeout = timeout
    this.watchMs = watchMs
  }

  current(agent) { return this.#active.get(agent)?.view ?? null }

  wait(agent, options, signal) {
    signal.throwIfAborted()
    if (this.#closed) return Promise.resolve('unavailable')
    const now = Date.now()
    const last = this.#cooldown.get(agent)
    if (last && now < last.until) return Promise.resolve(last.outcome)
    let entry = this.#active.get(agent)
    if (entry && (entry.view.mode !== options.mode || entry.view.reason !== options.reason || entry.callers.size >= 16)) return Promise.resolve('pending')
    if (!entry) {
      const view = Object.freeze({ id: randomUUID(), mode: options.mode, reason: options.reason, expiresAt: now + this.timeout })
      const timer = setTimeout(() => this.finish(agent, 'timeout', view.id), this.timeout)
      entry = { view, timer, callers: new Set() }
      this.#active.set(agent, entry)
    }
    return new Promise((resolve, reject) => {
      const done = outcome => {
        signal.removeEventListener('abort', abort)
        entry.callers.delete(done)
        if (signal.aborted) reject(signal.reason)
        else resolve(outcome)
      }
      const abort = () => {
        done('disconnected')
        if (!entry.callers.size) this.finish(agent, 'disconnected', entry.view.id)
      }
      entry.callers.add(done)
      signal.addEventListener('abort', abort, { once: true })
      if (entry.callers.size === 1) this.#notify(agent.session.id)
    })
  }

  finish(agent, outcome, id) {
    const entry = this.#active.get(agent)
    if (!entry || (id !== undefined && entry.view.id !== id)) return false
    if (Date.now() >= entry.view.expiresAt) outcome = 'timeout'
    this.#active.delete(agent)
    clearTimeout(entry.timer)
    if (outcome === 'declined' || outcome === 'timeout') {
      this.#cooldown.set(agent, { until: Date.now() + DISMISS_MS, outcome })
    }
    for (const done of entry.callers) done(outcome)
    this.#notify(agent.session.id)
    return true
  }

  // One outstanding long read per visible dock. No Session activation,
  // credential lookup, polling agent/status or background SSH probe.
  watch(sessionId, after, lookup, signal) {
    signal.throwIfAborted()
    const read = () => this.#closed ? null : this.current(lookup(sessionId))
    const value = read()
    if (this.#closed || (value?.id ?? '') !== after) return Promise.resolve(value)
    const waiting = this.#watchers.get(sessionId) ?? new Set()
    if (waiting.size >= 12 || this.#watchers.size >= 128) throw new Error('连接面板过多，请稍后重试。')
    this.#watchers.set(sessionId, waiting)
    return new Promise((resolve, reject) => {
      const done = () => {
        clearTimeout(timer)
        signal.removeEventListener('abort', done)
        waiting.delete(done)
        if (!waiting.size) this.#watchers.delete(sessionId)
        if (signal.aborted) reject(signal.reason)
        else {
          try { resolve(read()) } catch (error) { reject(error) }
        }
      }
      const timer = setTimeout(done, this.watchMs)
      waiting.add(done)
      signal.addEventListener('abort', done, { once: true })
    })
  }

  #notify(id) { for (const done of this.#watchers.get(id) ?? []) done() }

  dispose() {
    this.#closed = true
    for (const agent of this.#active.keys()) this.finish(agent, 'disconnected')
    for (const id of this.#watchers.keys()) this.#notify(id)
  }
}
