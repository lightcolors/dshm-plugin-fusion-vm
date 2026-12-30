import { randomUUID } from 'node:crypto'
import { isDeepStrictEqual } from 'node:util'
import { normalizeProfile } from './profiles.js'
import { parseTarget, probe, runSSH } from './ssh.js'

const stale = '档案或自动授权设置已变化。请刷新并重新核对。'
const failed = '无法读写自动授权设置，请刷新核对状态。'
const fingerprint = /^SHA256:[A-Za-z0-9+/]{43}$/

function exactProfile(input) {
  const profile = normalizeProfile(input)
  if (!profile.id || !isDeepStrictEqual(profile, input)) throw new Error(stale)
  return Object.freeze(profile)
}

// This record lives outside the tool-editable profile domain. A profile ID or
// key filename alone must never confer a grant on a replacement endpoint.
const valueSchema = {
  parse({ profile, keyFingerprint, hostFingerprint }) {
    for (const value of [keyFingerprint, hostFingerprint]) {
      if (typeof value !== 'string' || !fingerprint.test(value)) throw new Error(failed)
    }
    return Object.freeze({ profile: exactProfile(profile), keyFingerprint, hostFingerprint })
  },
}
const spec = { name: 'local_fusion_vm_automation', version: 1, tables: { grants: { valueSchema } } }

export class Automation {
  #domain
  #tail = Promise.resolve()
  #revision = randomUUID()
  #lifetime = new AbortController()
  #grant
  #suspended = false

  constructor(ctx, profiles, pairing, launch, revoke) {
    Object.assign(this, { ctx, profiles, pairing, launch, revoke })
  }

  // Serialize profile mutations with grant commits, never with network I/O.
  #run(action) {
    const result = this.#tail.then(async () => {
      this.#lifetime.signal.throwIfAborted()
      try {
        this.#domain ??= await this.ctx.storageDomain.open(spec)
        this.#grant ??= this.#domain.table('grants').get('default') ?? null
      } catch { throw new Error(failed) }
      return action(this.#domain.table('grants'))
    })
    this.#tail = result.catch(() => {})
    return result
  }

  async #clear(table) {
    this.#revision = randomUUID()
    this.#suspended = true
    const closing = this.revoke()
    try { await table.delete('default') }
    catch {
      // Keep the saved selection visible for a retry, but never use it again.
      throw new Error('自动授权已暂停，关闭未能保存。请在重启前重试关闭。')
    } finally { await closing }
    this.#grant = null
    this.#suspended = false
  }

  list() { return this.profiles.list() }
  save(row) { return this.#edit(row.id, row, () => this.profiles.save(row)) }
  remove(id) { return this.#edit(id, null, () => this.profiles.remove(id)) }

  #edit(id, replacement, write) {
    // A new profile gets a fresh, host-generated ID and cannot replace a grant.
    if (!id) return write()
    return this.#run(async table => {
      if (id === this.#grant?.profile.id && !isDeepStrictEqual(replacement, this.#grant.profile)) {
        await this.#clear(table)
      }
      this.#revision = randomUUID()
      return write()
    })
  }

  async #view(table) {
    const profiles = await this.list()
    if (this.#grant && !profiles.some(p => isDeepStrictEqual(p, this.#grant.profile))) await this.#clear(table)
    return { profiles, selected: this.#grant?.profile.id ?? '', revision: this.#revision, suspended: this.#suspended }
  }

  current() {
    return this.#run(async table => {
      if (this.#suspended) return null
      if (this.#grant) await this.#view(table)
      return this.#grant
    })
  }

  matches(grant) { return !!grant && !this.#suspended && this.#grant === grant && !this.#lifetime.signal.aborted }

  async settings(input, signal) {
    signal = AbortSignal.any([signal, this.#lifetime.signal])
    signal.throwIfAborted()
    if (!Object.keys(input).length) return this.#run(table => this.#view(table))
    const { revision } = input
    if (input.profile === null) return this.#run(async table => {
      signal.throwIfAborted()
      if (revision !== this.#revision) throw new Error(stale)
      await this.#clear(table)
      return this.#view(table)
    })
    const profile = exactProfile(input.profile)
    const check = async table => {
      const view = await this.#view(table)
      signal.throwIfAborted()
      if (revision !== view.revision || view.selected || !view.profiles.some(p => isDeepStrictEqual(p, profile))) throw new Error(stale)
      return view
    }
    await this.#run(check)
    const { grant } = await this.verify(profile, signal)
    return this.#run(async table => {
      const view = await check(table)
      try { await table.put('default', grant) } catch { throw new Error(failed) }
      this.#grant = grant
      this.#revision = randomUUID()
      return { ...view, selected: profile.id, revision: this.#revision }
    })
  }

  async verify(profile, signal, expected) {
    const target = parseTarget(profile.address, profile.key)
    signal.throwIfAborted()
    const key = await this.pairing.key(target, false)
    signal.throwIfAborted()
    if (!key.exists || (expected && expected.keyFingerprint !== key.fingerprint)) throw new Error('请先在虚拟机面板核对密钥并完成配对。')
    await this.pairing.verifyIdentity(target, key.fingerprint, signal)
    signal.throwIfAborted()
    const host = await this.pairing.scan(target, signal)
    signal.throwIfAborted()
    if (!host.trusted || (expected && expected.hostFingerprint !== host.fingerprint)) throw new Error('请先在虚拟机面板核对并信任主机指纹。')
    const grant = valueSchema.parse({ profile, keyFingerprint: key.fingerprint, hostFingerprint: host.fingerprint })
    const checked = await probe((cmd, opts) => runSSH(target, cmd, { ...opts, launch: this.launch }), target, signal)
    return { grant, target, checked }
  }

  async dispose() {
    this.#lifetime.abort()
    await this.#tail
    await Promise.all([this.#domain?.close(), this.profiles.dispose()])
  }
}
