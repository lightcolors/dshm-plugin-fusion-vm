import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { createRequire } from 'node:module'
import test from 'node:test'
import { pathToFileURL } from 'node:url'
import { Profiles, normalizeProfile } from '../src/profiles.js'
import { DEFAULT_KEY } from '../src/ssh.js'

const address = 'dev@10.1.2.3'
const draft = { address, name: 'Linux', localRoot: '/项目 1/', remoteRoot: '/home/dev/code/' }
const extra = { password: 'not-stored', privateKey: 'not-stored', command: 'no', authorized: true, sessionId: 'x' }
const normalized = { id: '', name: 'Linux', address: `${address}:22`, key: DEFAULT_KEY, localRoot: '/项目 1', remoteRoot: '/home/dev/code' }

function memoryStorage() {
  const rows = new Map()
  const db = {
    rows, opens: 0, closes: 0,
    async open(spec) {
      db.opens++
      if (db.failOpen) throw new Error('private backend details')
      const schema = spec.tables.profiles.valueSchema
      const records = new Map(Array.from(rows, ([id, raw]) => [id, schema.parse(raw)]))
      return {
        table: () => ({
          get size() { return records.size },
          get: id => records.get(id),
          entries: () => records.entries(),
          async put(id, value) {
            if (db.failWrite) throw new Error('private backend details')
            rows.set(id, structuredClone(value))
            records.set(id, value)
          },
          async delete(id) {
            rows.delete(id)
            return records.delete(id)
          },
        }),
        async close() { db.closes++ },
      }
    },
  }
  return db
}

test('normalizeProfile canonicalizes addresses, applies safe defaults and only returns metadata', () => {
  assert.deepEqual(normalizeProfile({ address, name: '   ', key: '' }), {
    ...normalized, name: `${address}:22`, localRoot: '', remoteRoot: '',
  })
  assert.deepEqual(normalizeProfile({ ...draft, ...extra }), normalized)
  const edited = { ...normalized, id: randomUUID(), key: 'dev-key', address: 'me@127.0.0.1:2222' }
  assert.deepEqual(normalizeProfile({ ...edited, address: ' me@127.0.0.1:02222 ' }), edited)
  assert.deepEqual(normalizeProfile(normalized), normalized)
  assert.equal(normalizeProfile({ address, name: '🔧'.repeat(80) }).name.length, 160)
})

test('rejects invalid endpoints, malformed fields, untrusted IDs, and key material', () => {
  for (const input of [null, 5, [], {}, Object.create({ address })]) assert.throws(() => normalizeProfile(input))
  for (const [field, values] of Object.entries({
    id: ['../escape', 'not-an-id', ' ', false, null],
    name: [false, '\ud800', 'abc\n', 'a\u202eb', 'x'.repeat(81)],
    address: ['dev@8.8.8.8', 'dev@10.1.2.3:0', `\n${address}`, [address], 'dev:pass@10.1.2.3'],
    key: ['../id_dev', 'dev.pub', '-----BEGIN OPENSSH PRIVATE KEY-----', 'a\u0000b', ['dev'], null],
  })) {
    for (const value of values) assert.throws(() => normalizeProfile({ address, [field]: value }))
  }
})

test('mapping requires paired, absolute non-root paths with no traversal or ambiguous components', () => {
  for (const field of ['localRoot', 'remoteRoot']) {
    for (const value of [null, false, '', '/', '//', ' //a', 'src', '~/src', '/a//b', '/x//', '/a/..', '/a/./b',
      '/x\n', '/x\u001b', '/a\u2028b', '/x\udc00', '/' + '中'.repeat(1366)]) {
      assert.throws(() => normalizeProfile({ ...draft, [field]: value }))
    }
  }
  assert.equal(normalizeProfile({ ...draft, remoteRoot: '/a/.repo/v1..2/' }).remoteRoot, '/a/.repo/v1..2')
})

test('CRUD persists only allowed fields, returns copies, and refuses stale/forged edits', async () => {
  const storageDomain = memoryStorage()
  const store = new Profiles({ storageDomain })
  assert.equal(storageDomain.opens, 0)
  await assert.rejects(store.save({ ...draft, id: 'forged' }))
  await assert.rejects(store.remove(''))
  assert.equal(storageDomain.opens, 0)
  const input = { ...draft, ...extra }
  const pending = store.save(input)
  input.name = 'changed after save()'
  const saved = await pending
  const id = saved.id
  assert.ok(id)
  const expected = { ...normalized, id }
  assert.deepEqual(saved, expected)
  assert.deepEqual(storageDomain.rows.get(id), expected)
  saved.address = 'bad'
  const [listed] = await store.list()
  listed.name = 'not saved'
  assert.deepEqual(await store.list(), [expected])
  await assert.rejects(store.save({ ...expected, id: randomUUID() }), /不存在/)
  const changed = await store.save({ ...expected, name: 'new', ...extra })
  assert.deepEqual(changed, { ...expected, name: 'new' })
  await store.dispose()
  const again = new Profiles({ storageDomain })
  assert.deepEqual(await again.list(), [changed])
  const removing = again.remove(id)
  const stale = again.save(changed)
  assert.equal(await removing, undefined)
  await assert.rejects(stale, /不存在/)
  assert.deepEqual(await again.list(), [])
  assert.equal(storageDomain.rows.size, 0)
  await again.dispose()
})

test('single open, ordered busy operations, capacity checks and idempotent close', async () => {
  const storageDomain = memoryStorage()
  const store = new Profiles({ storageDomain })
  const created = Promise.all(Array.from({ length: 100 }, () => store.save(draft)))
  const overflow = assert.rejects(store.save(draft), /100/)
  const listed = store.list()
  const closing = Promise.all([store.dispose(), store.dispose()])
  await assert.rejects(store.list(), /已关闭/)
  const saved = await created
  assert.equal(new Set(saved.map(row => row.id)).size, 100)
  assert.deepEqual(await listed, saved)
  await Promise.all([overflow, closing])
  assert.equal(storageDomain.opens, 1)
  assert.equal(storageDomain.closes, 1)
  const unused = new Profiles({})
  await unused.dispose()
})

test('storage failures are redacted and a failed operation does not poison the queue', async () => {
  const storageDomain = memoryStorage()
  const store = new Profiles({ storageDomain })
  storageDomain.failOpen = true
  await assert.rejects(store.list(), /无法读写连接档案/)
  storageDomain.failOpen = false
  storageDomain.failWrite = true
  await assert.rejects(store.save(draft), /无法读写连接档案/)
  assert.deepEqual(await store.list(), [])
  storageDomain.failWrite = false
  const saved = await store.save(draft)
  assert.deepEqual(await store.list(), [saved])
  assert.equal(storageDomain.opens, 2)
  await store.dispose()
})

test('stored profiles are revalidated without leaking extra fields or silently replacing a key', async () => {
  const storageDomain = memoryStorage()
  const id = randomUUID()
  const expected = { ...normalized, id }
  const store = new Profiles({ storageDomain })
  for (const bad of [{ ...expected, key: '' }, { ...expected, id: '' }, { ...expected, address: 'dev@8.8.8.8' }]) {
    storageDomain.rows.set(id, bad)
    await assert.rejects(store.list(), /无法读写连接档案/)
  }
  storageDomain.rows.set(id, { ...expected, ...extra })
  assert.deepEqual(await store.list(), [expected])
  await store.dispose()
  storageDomain.rows.set(id, { ...expected, id: randomUUID() })
  const corrupt = new Profiles({ storageDomain })
  await assert.rejects(corrupt.list(), /不一致/)
  await assert.rejects(corrupt.save(expected), /不一致/)
  await assert.rejects(corrupt.remove(id), /不一致/)
  await corrupt.dispose()
})

test('installed DSH DomainFacility opens, validates, persists and releases the isolated domain', {
  skip: !process.env.DSH_INSTALL_DIR,
}, async () => {
  const resolve = createRequire(`${process.env.DSH_INSTALL_DIR}/package.json`).resolve
  const { DomainFacility, defineDomain } = await import(pathToFileURL(resolve('@deepseek-ai/dsh-storage-domain')))
  const data = { tables: { profiles: {} }, global: null }
  const changes = []
  const descriptors = []
  let closes = 0
  const kv = {
    async open(descriptor) {
      descriptors.push(descriptor)
      return {
        loadAll: async () => structuredClone(data),
        async putRecord(table, id, value) { data.tables[table][id] = structuredClone(value) },
        async deleteRecord(table, id) { delete data.tables[table][id] },
        async close() { closes++ },
      }
    },
  }
  const facility = new DomainFacility({
    storage: { backend: { get: () => ({ kv }) } },
    emit: (name, change) => changes.push([name, change]), logger: { warn() {} },
  }, { backend: 'isolated' })
  const ctx = { storageDomain: { open: spec => facility.open(defineDomain(spec)) } }
  const first = new Profiles(ctx)
  const saved = await first.save({ ...draft, ...extra })
  assert.deepEqual(descriptors, [{ name: 'local_fusion_vm', version: 1, tables: ['profiles'], hasGlobal: false }])
  assert.deepEqual(data.tables.profiles[saved.id], { ...normalized, id: saved.id })
  assert.deepEqual(changes[0][1].value, saved)
  await first.dispose()
  const second = new Profiles(ctx)
  assert.deepEqual(await second.list(), [saved])
  const updated = await second.save({ ...saved, name: 'updated' })
  assert.equal(data.tables.profiles[saved.id].name, updated.name)
  await second.remove(saved.id)
  assert.deepEqual(data.tables.profiles, {})
  assert.deepEqual(changes.map(([, change]) => change.operation), ['put', 'put', 'deleted'])
  await second.dispose()
  assert.equal(closes, 2)
  assert.equal(facility.get('local_fusion_vm'), undefined)
})
