import { randomUUID } from 'node:crypto'
import { DEFAULT_KEY, parseTarget } from './ssh.js'

const MAX_PROFILES = 100
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/
const UNSAFE_TEXT = /[\p{Cc}\p{Cs}\p{Zl}\p{Zp}\p{Bidi_Control}]/u

function checkId(id) {
  if (typeof id !== 'string' || !UUID.test(id)) throw new Error('连接档案 ID 无效。')
}

function text(value = '') {
  if (typeof value !== 'string' || UNSAFE_TEXT.test(value)) {
    throw new Error('连接信息必须是单行文本，不能含有控制字符。')
  }
  return value
}

function projectRoot(value) {
  const path = text(value)
  if (!path) return ''
  if (Buffer.byteLength(path) > 4096 || !path.startsWith('/') || path === '/' || path.includes('//') ||
      path.split('/').some(part => part === '.' || part === '..')) {
    throw new Error('映射需填写项目目录的绝对路径（最多 4096 字节），不能使用根目录、重复斜杠、. 或 ..。')
  }
  return path.replace(/\/$/, '')
}

// Project to this exact shape before *any* write. The identity is a filename,
// not key material. A saved profile never grants access to an agent or session.
export function normalizeProfile(input) {
  if (!input || typeof input !== 'object' || Array.isArray(input)) throw new Error('连接档案格式无效。')
  const field = key => Object.hasOwn(input, key) ? input[key] : undefined
  const id = text(field('id'))
  if (id) checkId(id)
  const target = parseTarget(text(field('address')).trim(), text(field('key')).trim() || DEFAULT_KEY)
  const name = text(field('name')).trim() || target.label
  if (name.length > 160 || [...name].length > 80) throw new Error('连接名称最多 80 个字符。')
  const localRoot = projectRoot(field('localRoot'))
  const remoteRoot = projectRoot(field('remoteRoot'))
  if (Boolean(localRoot) !== Boolean(remoteRoot)) throw new Error('本机和 Linux 项目目录需同时填写或同时留空。')
  return { id, name, address: target.label, key: target.key, localRoot, remoteRoot }
}

// storageDomain calls valueSchema.parse when loading a record. Do not apply
// defaults to a damaged stored identity, e.g. silently switching its key.
const valueSchema = {
  parse(raw) {
    const row = normalizeProfile(raw)
    if (!row.id || Object.keys(row).some(key => row[key] !== raw[key])) {
      throw new Error('已存连接档案不完整。')
    }
    return Object.freeze(row)
  },
}
const domainSpec = { name: 'local_fusion_vm', version: 1, tables: { profiles: { valueSchema } } }

class ProfileError extends Error {}

function checkRecord(id, row) {
  if (!row) throw new ProfileError('连接档案不存在，可能已被删除。请刷新列表。')
  if (row.id !== id) throw new ProfileError('连接档案 ID 与存储记录不一致。')
}

export class Profiles {
  #ctx
  #domain
  #tail = Promise.resolve()
  #closing

  constructor(ctx) {
    this.#ctx = ctx
  }

  // One domain per plugin instance. Queue reads and read/modify/write pairs as
  // well as writes, so stale edits cannot recreate a just-deleted profile.
  #run(action) {
    if (this.#closing) throw new Error('连接档案库已关闭。')
    const result = this.#tail.then(async () => {
      try {
        this.#domain ??= await this.#ctx.storageDomain.open(domainSpec)
        return await action(this.#domain.table('profiles'))
      } catch (error) {
        if (error instanceof ProfileError) throw error
        // Backend diagnostics may contain paths or untrusted record contents.
        throw new Error('无法读写连接档案，请检查 DSH 存储或重试。')
      }
    })
    this.#tail = result.then(() => {}, () => {})
    return result
  }

  async list() {
    return this.#run(table => Array.from(table.entries(), ([id, row]) => {
      checkRecord(id, row)
      return { ...valueSchema.parse(row) }
    }))
  }

  async save(input) {
    const row = normalizeProfile(input)
    return this.#run(async table => {
      if (row.id) {
        checkRecord(row.id, table.get(row.id))
      } else {
        if (table.size >= MAX_PROFILES) throw new ProfileError(`最多可保存 ${MAX_PROFILES} 份连接档案。`)
        row.id = randomUUID()
      }
      await table.put(row.id, Object.freeze(row))
      return { ...row }
    })
  }

  async remove(id) {
    checkId(id)
    return this.#run(async table => {
      checkRecord(id, table.get(id))
      await table.delete(id)
    })
  }

  async dispose() {
    this.#closing ??= this.#tail.then(() => this.#domain?.close())
    await this.#closing
  }
}
