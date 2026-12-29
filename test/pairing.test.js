import assert from 'node:assert/strict'
import { test } from 'node:test'
import childProcess, { execFile } from 'node:child_process'
import { createHash, createHmac, generateKeyPairSync, createECDH, randomBytes, sign } from 'node:crypto'
import { createServer } from 'node:net'
import { mkdtemp, readFile, stat, rm, mkdir, chmod, writeFile, symlink, readdir } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { promisify } from 'node:util'
import { parseTarget, DEFAULT_KEY } from '../src/ssh.js'
import { Pairing, authorizeCommand } from '../src/pairing.js'

const run = promisify(execFile)
const target = parseTarget('dev@127.0.0.1')
const alternate = parseTarget('dev@127.0.0.1:2200')
const synth = n => 'ssh-ed25519 ' + Buffer.concat([Buffer.from('0000000b7373682d6564323535313900000020', 'hex'), Buffer.alloc(32, n)]).toString('base64')

async function fixture(t) {
  const home = await mkdtemp(join(tmpdir(), 'fusion-pair-'))
  t.after(() => rm(home, { recursive: true, force: true }))
  const dir = join(home, '.ssh')
  const hostFile = join(dir, 'known_hosts')
  const key = join(dir, DEFAULT_KEY)
  const state = { host: synth(1), calls: 0 }
  const pairing = new Pairing({ home, fetchKey: async () => { state.calls++; return state.host } })
  return { home, dir, key, hostFile, state, pairing }
}

test('宿主回调只在第三个参数提供握手诊断，成功时单独返回密钥查询结果', async t => {
  const { home, dir, hostFile, key } = await fixture(t)
  const pairing = new Pairing({ home })
  const pub = synth(8)
  const fingerprint = 'SHA256:' + createHash('sha256').update(Buffer.from(pub.split(' ')[1], 'base64')).digest('base64').replace(/=+$/, '')
  const diagnostic = `debug1: Server host key: ssh-ed25519 ${fingerprint}\r\nHost key verification failed.\r\n`
  const exit = Object.assign(new Error('private argv'), { code: 255 })
  const stub = t.mock.method(childProcess, 'execFile', (binary, args, options, cb) => {
    if (args[0] === '-F') return cb(null, Buffer.from(`127.0.0.1 ${pub}\n`), Buffer.alloc(0))
    if (args[0] === '-y') return cb(null, `${pub}\n`, '')
    cb(exit, Buffer.alloc(0), Buffer.from(diagnostic))
  })
  assert.deepEqual(await pairing.scan(target), { fingerprint, trusted: false })
  assert.equal(exit.stderr, undefined)
  await assert.rejects(stat(hostFile), { code: 'ENOENT' })
  const [, args, options] = stub.mock.calls[0].arguments
  assert.ok(args.includes('StrictHostKeyChecking=yes'))
  assert.equal(options.env.HOME, home); assert.equal(options.env.SSH_ASKPASS_REQUIRE, 'never')
  assert.equal(options.timeout, 12000); assert.equal(options.maxBuffer, 65536); assert.equal(options.killSignal, 'SIGKILL')
  await mkdir(dir, { mode: 0o700 })
  await writeFile(hostFile, `127.0.0.1 ${pub}\n`, { mode: 0o600 })
  await writeFile(key, 'test-only', { mode: 0o600 })
  assert.deepEqual(await pairing.scan(target), { fingerprint, trusted: true })
  await pairing.verifyIdentity(target, fingerprint)
  assert.equal(stub.mock.callCount(), 4)
})

test('握手诊断缺失、重复、超限、超时或异常退出时拒绝信任并隐藏原始信息', async t => {
  const { home } = await fixture(t)
  const pairing = new Pairing({ home })
  const keyLine = `debug1: Server host key: ssh-ed25519 SHA256:${'A'.repeat(43)}\n`
  const diagnostic = `${keyLine}Host key verification failed.\nprivate details`
  let result
  t.mock.method(childProcess, 'execFile', (binary, args, options, cb) => {
    if (!result) throw new Error('private details')
    cb(...result)
  })
  for (const [failure, stderr, message] of [
    [{ code: 255 }, undefined, /未返回完整输出/],
    [{ code: 255 }, '', /未返回主机指纹诊断/],
    [{ code: 255 }, keyLine + diagnostic, /未取得/],
    [{ code: 255 }, keyLine, /未取得/],
    [{ code: 1 }, diagnostic, /未取得/],
    [{ code: 255, killed: true }, diagnostic, /超时/],
    [{ code: 255, signal: 'SIGTERM' }, diagnostic, /无法运行/],
    [{ code: 'ERR_CHILD_PROCESS_STDIO_MAXBUFFER', killed: true }, diagnostic, /输出过长/],
    [{ code: 'ENOENT' }, diagnostic, /无法运行/],
    [{ code: 255 }, 'private details: Connection refused', /连接被拒绝/],
  ]) {
    result = [Object.assign(new Error('private argv'), failure), '', stderr]
    await assert.rejects(pairing.scan(target), error => {
      assert.match(error.message, message); assert.doesNotMatch(error.message, /private|matchAll|SHA256/)
      return true
    })
  }
  result = null
  await assert.rejects(pairing.scan(target), /无法运行本机 SSH 工具/)
  assert.deepEqual(await readdir(home), [])
})

test('取消配对时丢弃迟到的握手结果，无法获取已有主机记录时禁止追加', async t => {
  const { home, dir, hostFile, pairing } = await fixture(t)
  const controller = new AbortController()
  const exit = { code: 255 }
  t.mock.method(childProcess, 'execFile', (binary, args, options, cb) => {
    if (args[0] === '-F') return cb({ code: 1 }, undefined, '')
    controller.abort()
    cb(exit, '', `debug1: Server host key: ssh-ed25519 SHA256:${'A'.repeat(43)}\nHost key verification failed.\n`)
  })
  await assert.rejects(new Pairing({ home }).scan(target, controller.signal), { name: 'AbortError' })
  const { fingerprint } = await pairing.scan(target)
  await mkdir(dir, { mode: 0o700 })
  await writeFile(hostFile, '# existing\n', { mode: 0o600 })
  await assert.rejects(pairing.trust(target, fingerprint), /未返回完整输出/)
  assert.equal(await readFile(hostFile, 'utf8'), '# existing\n')
})

test('生成专用密钥：不读取私钥，公钥指纹与系统工具一致，重复调用不覆盖', async t => {
  const { pairing, dir, key } = await fixture(t)
  assert.deepEqual(await pairing.key(target), { exists: false })
  await assert.rejects(stat(dir), { code: 'ENOENT' })
  const [a, b] = await Promise.all([pairing.key(target, true), pairing.key(target, true)])
  assert.deepEqual(a, b)
  assert.deepEqual(Object.keys(a).sort(), ['exists', 'fingerprint', 'publicKey'])
  assert.equal(a.exists, true)
  assert.equal((await stat(dir)).mode & 0o777, 0o700)
  assert.equal((await stat(key)).mode & 0o777, 0o600)
  assert.equal((await readFile(key + '.pub', 'utf8')).trim(), a.publicKey)
  const result = await run('/usr/bin/ssh-keygen', ['-lf', key + '.pub'], { timeout: 3000 })
  assert.equal(result.stdout.split(/\s+/)[1], a.fingerprint)
  await pairing.verifyIdentity(target, a.fingerprint)
  await assert.rejects(pairing.verifyIdentity(target, 'wrong'), /不匹配/)
  assert.deepEqual((await readdir(dir)).sort(), [DEFAULT_KEY, DEFAULT_KEY + '.pub'])
})

test('密钥选择器只列出可用的 Ed25519 文件名，不返回注释、孤立文件、链接和密钥内容', async t => {
  const { pairing, dir, state } = await fixture(t)
  assert.deepEqual(await pairing.identities(), [])
  await pairing.key(target, true)
  const add = (name, data, mode = 0o600) => writeFile(join(dir, name), data, { mode })
  await add('dev_key', 'placeholder'); await add('dev_key.pub', synth(9) + ' not-shared')
  await add('insecure', 'placeholder', 0o644); await chmod(join(dir, 'insecure'), 0o644)
  await add('insecure.pub', synth(8)); await add('orphan.pub', synth(3)); await add('notes', 'unrelated')
  await symlink(join(dir, 'dev_key.pub'), join(dir, 'linked.pub'))
  await add('linked', 'placeholder'); await add('unsupported', 'placeholder'); await add('unsupported.pub', 'unsupported')
  assert.deepEqual(await pairing.identities(), ['dev_key', DEFAULT_KEY])
  assert.equal(state.calls, 0)
})

test('拒绝非法路径、修改其他身份、覆盖不完整密钥，以及不安全的私钥权限', async t => {
  const { pairing, dir, key } = await fixture(t)
  await assert.rejects(pairing.key(parseTarget('dev@127.0.0.1', 'id_other'), true), /专用密钥/)
  await assert.rejects(pairing.key({ ...target, key: '../invalid' }, true))
  await mkdir(dir, { mode: 0o700 })
  await writeFile(key, 'placeholder', { mode: 0o600 })
  await assert.rejects(pairing.key(target, true), /不会覆盖/)
  await writeFile(key + '.pub', synth(1), { mode: 0o600 })
  await chmod(key, 0o644)
  await assert.rejects(pairing.key(target), /权限/)
})

test('仅探测不落信任：复查指纹后登记，支持非标准端口且重复确认幂等', async t => {
  const { pairing, hostFile, state } = await fixture(t)
  const scan = await pairing.scan(alternate)
  assert.equal(scan.trusted, false)
  await assert.rejects(stat(hostFile), { code: 'ENOENT' })
  assert.deepEqual(await pairing.trust(alternate, scan.fingerprint), { ...scan, trusted: true })
  assert.equal(state.calls, 2)
  await pairing.trust(alternate, scan.fingerprint)
  assert.equal((await pairing.scan(target)).trusted, false)
  assert.equal((await pairing.scan(alternate)).trusted, true)
  assert.equal((await readFile(hostFile, 'utf8')).trim(), `[127.0.0.1]:2200 ${state.host}`)
  assert.equal((await stat(hostFile)).mode & 0o777, 0o600)
})

test('指纹不符、主机换钥、已有冲突均拒绝保存，并保留原记录', async t => {
  const { pairing, hostFile, state } = await fixture(t)
  const before = await pairing.scan(target)
  state.host = synth(2)
  await assert.rejects(pairing.trust(target, before.fingerprint), /主机指纹已变化/)
  await assert.rejects(stat(hostFile), { code: 'ENOENT' })
  const later = await pairing.scan(target)
  await pairing.trust(target, later.fingerprint)
  const good = await readFile(hostFile, 'utf8')
  state.host = synth(1)
  await assert.rejects(pairing.scan(target), /不同或受限/)
  await assert.rejects(pairing.trust(target, before.fingerprint), /不同或受限/)
  assert.equal(await readFile(hostFile, 'utf8'), good)
})

test('与系统哈希记录匹配并发确认：不重复写入，换钥后不覆盖', async t => {
  const { pairing, hostFile, state } = await fixture(t)
  const { fingerprint } = await pairing.scan(alternate)
  await Promise.all([pairing.trust(alternate, fingerprint), pairing.trust(alternate, fingerprint)])
  assert.equal((await readFile(hostFile, 'utf8')).trim(), `[127.0.0.1]:2200 ${state.host}`)
  // Build a version-1 OpenSSH hostname fixture; this platform's ssh-keygen
  // -H leaves bracketed nonstandard-port hosts in plaintext.
  const salt = randomBytes(20)
  const hash = createHmac('sha1', salt).update('[127.0.0.1]:2200').digest('base64')
  const hashed = `|1|${salt.toString('base64')}|${hash} ${state.host}\n`
  await writeFile(hostFile, hashed)
  assert.deepEqual(await pairing.scan(alternate), { fingerprint, trusted: true })
  state.host = synth(3)
  await assert.rejects(pairing.scan(alternate), /不同或受限/)
  assert.equal(await readFile(hostFile, 'utf8'), hashed)
})

test('主机记录与密钥软链接均拒绝，取消操作不继续握手', async t => {
  const { pairing, dir, key, hostFile, state } = await fixture(t)
  await mkdir(dir, { mode: 0o700 })
  const linkTo = join(dir, 'missing')
  await symlink(linkTo, hostFile)
  await symlink(linkTo, key)
  await assert.rejects(pairing.scan(target), /权限/)
  await assert.rejects(pairing.key(target, true), /权限/)
  await assert.rejects(pairing.scan(target, AbortSignal.abort()), { name: 'AbortError' })
  assert.equal(state.calls, 1)
  await assert.rejects(stat(linkTo), { code: 'ENOENT' })
})

test('授权命令仅使用格式合法的公钥；忽略注释，阻止注入和额外行', () => {
  assert.throws(() => authorizeCommand(synth(1) + '\n' + synth(2)), /公钥/)
  assert.throws(() => authorizeCommand('ssh-ed25519 ' + 'x'.repeat(68)), /公钥/)
  assert.throws(() => authorizeCommand('command="x" ' + synth(1)), /公钥/)
  assert.equal(authorizeCommand(synth(1) + ` '; $(echo unintended)`), authorizeCommand(synth(1)))
})

test('授权脚本保留旧内容、限制转发、允许 PTY，反复执行只写一次', async t => {
  const { home, dir } = await fixture(t)
  const auth = join(dir, 'authorized_keys')
  await mkdir(dir, { mode: 0o700 })
  const comment = `# disabled ${synth(9)}`
  await writeFile(auth, comment)
  const cmd = authorizeCommand(synth(9))
  const local = () => run('/bin/sh', ['-c', cmd], { timeout: 3000, env: { HOME: home, PATH: '/usr/bin:/bin:/system/bin' } })
  await local(); await local()
  const lines = (await readFile(auth, 'utf8')).trim().split('\n')
  assert.deepEqual(lines, [comment, 'no-agent-forwarding,no-port-forwarding,no-X11-forwarding ' + synth(9) + ' dshm-fusion-vm'])
  assert.equal((await stat(auth)).mode & 0o777, 0o600)
})

// A loopback-only fixture implements the initial server greeting and a signed
// SSH reply using throwaway keys. It deliberately has no user-auth service.
function testServer({ invalidSignature = false } = {}) {
  const concat = (...parts) => Buffer.concat(parts.map(p => Buffer.from(p)))
  const u32 = n => { const b = Buffer.alloc(4); b.writeUInt32BE(n); return b }
  const str = b => concat(u32(b.length), b)
  const packet = payload => {
    let padding = 8 - ((payload.length + 5) % 8)
    if (padding < 4) padding += 8
    return concat(u32(payload.length + padding + 1), [padding], payload, randomBytes(padding))
  }
  const id = 'SSH-2.0-DSH-Isolated-Test', param = 'ecdh-sha2-nistp256', alg = 'ssh-ed25519'
  const pair = generateKeyPairSync('ed25519')
  const raw = pair.publicKey.export({ type: 'spki', format: 'der' }).subarray(-32)
  const pub = concat(str(alg), str(raw))
  const fingerprint = 'SHA256:' + createHash('sha256').update(pub).digest('base64').replace(/=+$/, '')
  const server = createServer(socket => {
    let hello, init, pending = Buffer.alloc(0)
    const names = [param, alg, 'aes128-ctr', 'aes128-ctr', 'hmac-sha2-256', 'hmac-sha2-256', 'none', 'none', '', '']
    const proposal = concat([20], randomBytes(16), ...names.map(str), [0], u32(0))
    socket.on('error', () => {})
    socket.setTimeout(3500, () => socket.destroy())
    socket.write(id + '\r\n')
    socket.on('data', data => {
      pending = concat(pending, data)
      if (!hello) {
        const nl = pending.indexOf(10)
        if (nl < 0) return
        hello = pending.toString('ascii', 0, nl).trim()
        pending = pending.subarray(nl + 1)
        socket.write(packet(proposal))
      }
      while (pending.length >= 5) {
        const n = pending.readUInt32BE()
        if (pending.length < n + 4) return
        const payload = pending.subarray(5, n + 4 - pending[4])
        pending = pending.subarray(n + 4)
        if (payload[0] === 20) { init = payload; continue }
        if (payload[0] !== 30) { socket.destroy(); return }
        const client = payload.subarray(5)
        const ec = createECDH('prime256v1')
        const own = ec.generateKeys()
        let secret = ec.computeSecret(client)
        while (secret[0] === 0) secret = secret.subarray(1)
        if (secret[0] & 128) secret = concat([0], secret)
        const fields = [hello, id, init, proposal, pub, client, own, secret]
        const exchange = createHash('sha256').update(concat(...fields.map(str))).digest()
        const signature = concat(str(alg), str(sign(null, exchange, pair.privateKey)))
        if (invalidSignature) signature[signature.length - 1] ^= 1
        socket.write(packet(concat([31], str(pub), str(own), str(signature))))
      }
    })
  })
  return { server, fingerprint }
}

test('本机 OpenSSH + 隔离 SSH 服务：只读握手、指纹复验、临时资源清理', async t => {
  const { home, hostFile } = await fixture(t)
  const { server, fingerprint } = testServer()
  await new Promise((resolve, reject) => { server.on('error', reject); server.listen(0, '127.0.0.1', resolve) })
  t.after(() => new Promise(resolve => server.close(resolve)))
  const peer = parseTarget(`tester@127.0.0.1:${server.address().port}`)
  const pairing = new Pairing({ home })
  assert.deepEqual(await pairing.scan(peer), { fingerprint, trusted: false })
  await assert.rejects(stat(hostFile), { code: 'ENOENT' })
  await assert.rejects(pairing.trust(peer, 'SHA256:' + 'A'.repeat(43)), /主机指纹已变化/)
  await assert.rejects(stat(hostFile), { code: 'ENOENT' })
  assert.deepEqual(await pairing.trust(peer, fingerprint), { fingerprint, trusted: true })
  assert.deepEqual(await pairing.scan(peer), { fingerprint, trusted: true })
  assert.deepEqual(await readdir(home), ['.ssh'])
})

test('本机 OpenSSH：即使公钥指纹匹配，也不能登记未通过签名验证的主机', async t => {
  const { home } = await fixture(t)
  const { server, fingerprint } = testServer({ invalidSignature: true })
  await new Promise((resolve, reject) => { server.on('error', reject); server.listen(0, '127.0.0.1', resolve) })
  t.after(() => new Promise(resolve => server.close(resolve)))
  const peer = parseTarget(`tester@127.0.0.1:${server.address().port}`)
  await assert.rejects(new Pairing({ home }).trust(peer, fingerprint), /验证主机签名/)
  assert.deepEqual(await readdir(home), [])
})
