import { randomUUID } from 'node:crypto'
import { setTimeout as wait } from 'node:timers/promises'
import { stripVTControlCharacters } from 'node:util'
import { inDirectory, openSSH, sshError, terminate } from './ssh.js'

const LIMIT = 32768
const IDLE_MS = 15 * 60 * 1000

// The only child is ssh itself. There is deliberately no local interactive
// shell to receive queued input after a disconnection.
export class RemoteTerminal {
  #child
  #done
  #output = ''
  #dropped = false
  #idle
  #ending = false
  #exit

  get state() {
    return this.#exit ? 'exited' : this.#ending ? 'closing' : this.#child ? 'running' : 'closed'
  }

  async open(target, cwd, signal, launch = openSSH) {
    signal?.throwIfAborted()
    const marker = `fusion-${randomUUID()}`
    const command = inDirectory(cwd, `{ printf '%s' '${marker}'; exec /bin/bash --noprofile --norc -i; }`)
    const child = this.#child = launch(target, command, true)
    const ready = Promise.withResolvers()
    const done = Promise.withResolvers()
    this.#done = done.promise
    let greeting = '', diagnostic = '', started = false
    const fail = error => {
      ready.reject(error)
      void this.close()
    }
    const abort = () => fail(new Error('已取消打开虚拟机终端。'))
    const timeout = setTimeout(() => fail(new Error('虚拟机终端握手超时。')), 12000)
    signal?.addEventListener('abort', abort, { once: true })
    child.once('error', e => fail(new Error(`OpenSSH 启动失败：${e.code ?? '未知错误'}`)))
    child.stdin.on('error', () => { void this.close() })
    child.stderr.setEncoding('utf8').on('data', chunk => {
      if (started) this.#append(chunk)
      else diagnostic = (diagnostic + chunk).slice(-4096)
    })
    child.stdout.setEncoding('utf8').on('data', chunk => {
      if (started) return this.#append(chunk)
      greeting += chunk
      const pos = greeting.indexOf(marker)
      if (pos < 0) {
        greeting = greeting.slice(-marker.length)
        return
      }
      started = true
      this.#append(greeting.slice(pos + marker.length))
      greeting = ''
      ready.resolve()
    })
    child.once('close', (code, exitSignal) => {
      clearTimeout(this.#idle)
      this.#exit = { exitCode: code, signal: exitSignal }
      if (!started) ready.reject(code === 255 ? sshError(diagnostic) : new Error('远端没有启动交互式 Bash。请检查目录、Shell 和 PTY 权限。'))
      done.resolve()
    })
    try {
      await ready.promise
      this.#touch()
    } catch (error) {
      await this.close()
      throw error
    } finally {
      signal?.removeEventListener('abort', abort)
      clearTimeout(timeout)
    }
  }

  #append(text) {
    this.#output += text
    if (this.#output.length > LIMIT) {
      this.#output = this.#output.slice(-LIMIT)
      this.#dropped = true
    }
  }

  #touch() {
    clearTimeout(this.#idle)
    if (this.state === 'running') {
      this.#idle = setTimeout(() => { void this.close() }, IDLE_MS)
      this.#idle.unref?.()
    }
  }

  async interact(args, signal) {
    signal?.throwIfAborted()
    if (args.action === 'close') await this.close()
    if (args.action === 'send' || args.action === 'interrupt') {
      if (this.state !== 'running' || !this.#child.stdin.writable) throw new Error('终端已关闭。请重新 open。')
      const text = args.action === 'interrupt' ? '\x03' : args.text + (args.submit === false ? '' : '\n')
      if (!this.#child.stdin.write(text)) throw new Error('本次输入已进入缓冲区，暂勿重复发送。请先 read。')
    }
    this.#touch()
    const delay = args.waitMs ?? (args.action === 'read' ? 0 : 250)
    if (delay && this.state === 'running') await wait(delay, undefined, { signal })
    const output = stripVTControlCharacters(this.#output).replaceAll('\r\n', '\n').replace(/[\x00-\x08\x0b-\x1f\x7f]/g, '')
    const result = { state: this.state, output, truncated: this.#dropped, ...this.#exit }
    this.#output = ''
    this.#dropped = false
    return result
  }

  async close() {
    clearTimeout(this.#idle)
    if (this.#child && !this.#ending && !this.#exit) {
      this.#ending = true
      terminate(this.#child)
    }
    await this.#done
  }
}
