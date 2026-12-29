import assert from 'node:assert/strict'
import { spawn, spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, readFileSync, statSync, writeFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { NativePanel } from '../src/panel.js'
import { SSH, inDirectory, parseTarget, sshArgs } from '../src/ssh.js'

const target = parseTarget('dev@127.0.0.1:2222')
const shell = { path: '/usr/bin/zsh', name: 'zsh', args: ['-i'] }
const policy = { mode: 'danger-full-access' }
const makeAgent = id => ({ id, session: { id } })
const touch = (dir, name) => writeFileSync(join(dir, name), '', { flag: 'wx' })
const line = 'exec /usr/bin/ssh "$@"'

function fake() {
  const agent = makeAgent('a')
  const records = new Map()
  const guards = new Set()
  const state = { policy, shells: [shell], opens: 0, closes: [], records, guards, agent }
  const controller = {
    environment() { return { maxCols: 95, maxRows: 27 } },
    async shells() { return state.shells },
    list(sessionId) { return [...records.values()].filter(r => r.agent.id === sessionId).map(r => r.info) },
    async openForAgent(agent, request, signal) {
      const id = 't' + ++state.opens
      const dir = request.env.ZDOTDIR
      const path = join(dir, '.zshenv')
      const info = { id, origin: 'agent', control: 'agent', state: 'running', exitCode: null, shell, sandboxMode: policy.mode }
      const record = { id, agent, dir, path, request, info, signal, script: readFileSync(path, 'utf8'),
        dirMode: statSync(dir).mode & 0o777, fileMode: statSync(path).mode & 0o777 }
      records.set(id, record)
      state.last = record
      if (state.allocate) await state.allocate(record)
      else touch(dir, 'ready')
      // No read(), mark(), drain(), or write() is available to the plugin.
      return { id, info, release() {
        record.gated = existsSync(join(dir, 'ready')) && !existsSync(join(dir, 'go'))
        info.control = 'user'; info.agentReleased = true
        if (state.release) state.release(record)
        else touch(dir, 'started')
      } }
    },
    async close(agent, id) {
      state.closes.push([agent.id, id])
      if (state.closeError) throw new Error('private error')
      if (records.has(id)) assert.equal(records.get(id).agent, agent)
      records.delete(id)
    },
  }
  const ctx = {
    sandboxPolicy: { resolve: () => state.policy },
    workingDirectory: { host: () => state.remote }, terminalController: controller,
    tools: { guard(fn) { guards.add(fn); return () => guards.delete(fn) } },
    get(key) { return this[key] },
  }
  const panel = new NativePanel(ctx)
  const check = (id, who = agent, name = 'user_terminal_read') => [...guards][0]?.({ name, arguments: { id }, agent: who })
  return Object.assign(state, { ctx, controller, panel, check })
}

test('key session: original policy, private startup, gate before user release, no local loop or automatic fallback', async t => {
  const { panel, agent, ctx, records, check, guards, closes } = fake()
  t.after(() => panel.dispose())
  const result = await panel.open(agent, target, { cwd: '/home/dev/project' })
  const entry = records.get(result.id)
  assert.deepEqual(result, { id: 't1', authorizing: false })
  assert.equal(entry.gated, true)
  assert.equal(entry.info.agentReleased, true)
  assert.equal(entry.info.control, 'user')
  assert.equal(entry.dirMode, 0o700)
  assert.equal(entry.fileMode, 0o600)
  assert.equal(existsSync(entry.dir), false)
  assert.equal(entry.request.policy, ctx.sandboxPolicy.resolve())
  assert.equal(entry.request.cwd, '/')
  assert.deepEqual(entry.request.preferredShells, ['zsh'])
  assert.equal(entry.request.cols, 95); assert.equal(entry.request.rows, 27)
  assert.equal(entry.request.env.HOME, entry.dir)
  assert.equal(entry.request.env.ENV, '/dev/null')
  assert.equal(entry.request.env.BASH_ENV, '/dev/null')
  assert.equal(entry.request.env.HISTFILE, '/dev/null')
  assert.equal(entry.request.env.SSH_ASKPASS_REQUIRE, 'never')
  assert.ok(entry.script.includes(line))
  assert.match(entry.script, /'BatchMode=yes'/)
  assert.match(entry.script, /'PreferredAuthentications=publickey'/)
  assert.match(entry.script, /'-tt'/)
  assert.match(entry.script, /'EscapeChar=none'/)
  assert.match(entry.script, /exec \/bin\/bash --noprofile --norc -i/)
  assert.equal(panel.status(agent).open, true)
  assert.match(check('t1'), /用户/)
  assert.match(check('t1', makeAgent('a')), /用户/)
  assert.equal(check('t1', agent, 'terminal_read'), undefined)
  assert.equal(check('t1', makeAgent('b')), undefined)
  assert.equal(check('t2'), undefined)
  await assert.rejects(panel.open(agent, target), /已有/)
  entry.info.state = 'exited'; entry.info.exitCode = 255
  assert.deepEqual(panel.status(agent), { open: false, state: 'exited', id: 't1', exitCode: 255, authorizing: false })
  assert.match(check('t1'), /用户/)
  await panel.close(agent); await panel.close(agent)
  assert.deepEqual(panel.status(agent), { open: false })
  assert.equal(check('t1'), undefined)
  assert.deepEqual(closes, [['a', 't1']])
  await panel.dispose()
  assert.equal(guards.size, 0)
})

test('authorization: single OpenSSH prompt via tty, no interactive remote or askpass, strict trust, stdin ignored', async t => {
  const s = fake(); t.after(() => s.panel.dispose())
  const authorize = `echo 'test public key only'`
  const result = await s.panel.open(s.agent, target, { authorize })
  assert.equal(result.authorizing, true)
  const { script, request } = s.last
  assert.ok(script.indexOf(' -echo') > -1 && script.indexOf(' -echo') < script.indexOf('/ready'))
  assert.ok(script.indexOf('/ready') < script.indexOf('/go'))
  assert.ok(script.indexOf('/go') < script.indexOf(line))
  assert.ok(script.includes("'SSH_ASKPASS_REQUIRE=never'"))
  assert.ok(script.includes(`'HOME=${process.env.DSHM_SANDBOX_HOME || homedir()}'`))
  for (const value of ['-T', '-n', 'BatchMode=no', 'NumberOfPasswordPrompts=1', 'PreferredAuthentications=password',
    'KbdInteractiveAuthentication=no', 'PubkeyAuthentication=no', 'StrictHostKeyChecking=yes', 'UpdateHostKeys=no',
    'GlobalKnownHostsFile=/dev/null', 'HostKeyAlgorithms=ssh-ed25519', 'IdentityAgent=none', 'PermitLocalCommand=no',
    'ForwardAgent=no', 'ClearAllForwardings=yes', 'ControlPath=none']) assert.ok(script.includes(`'${value}'`), value)
  assert.match(script, /UserKnownHostsFile="[^"\n]+\/known_hosts"/)
  assert.doesNotMatch(script, /BatchMode=yes|PreferredAuthentications=publickey|'-tt'|\/bin\/bash/)
  assert.ok(script.includes('test public key only'))
  assert.ok(!JSON.stringify(request).includes('test public key only'))
  assert.ok(!JSON.stringify(s.panel.status(s.agent)).includes('test public key only'))
  s.last.info.state = 'exited'; s.last.info.exitCode = 0
  await s.panel.open(s.agent, target)
  assert.equal(s.panel.status(s.agent).id, 't2')
  assert.deepEqual(s.closes, [['a', 't1']])
})

test('missing native APIs, privacy guard, unsupported profiles, wrong host or sandbox fail before allocation', async t => {
  const s = fake(); t.after(() => s.panel.dispose())
  const open = () => s.panel.open(s.agent, target)
  s.policy = { mode: 'workspace-write' }; await assert.rejects(open(), /完全访问/)
  s.policy = policy; s.remote = { id: 'other' }; await assert.rejects(open(), /本机/)
  s.remote = undefined; s.ctx.execHostPolicy = { allowedHosts: () => [{ kind: 'exec-host' }] }
  await assert.rejects(open(), /本机/)
  delete s.ctx.execHostPolicy
  s.ctx.terminalController = undefined; await assert.rejects(open(), /原生终端服务/)
  s.ctx.terminalController = s.controller
  for (const invalid of [[], [{ ...shell, path: '/tmp/zsh' }, shell], [{ ...shell, args: ['-c', 'ignored'] }]]) {
    s.shells = invalid
    await assert.rejects(open(), /未能安全启动/)
  }
  const noGuard = new NativePanel({ ...s.ctx, tools: undefined })
  await assert.rejects(noGuard.open(s.agent, target), /隐私保护/)
  assert.equal(s.opens, 0)
})

test('control characters, relative cwd, malformed target and empty authorization are refused', async t => {
  const s = fake(); t.after(() => s.panel.dispose())
  for (const cwd of ['relative', '/foo\r', '/\0', '/\u0015', '/foo\n', '/\u007f']) {
    await assert.rejects(s.panel.open(s.agent, target, { cwd }))
  }
  for (const authorize of [null, '', '   ', 'x\ny', 'echo\u001b', 'a'.repeat(8193)]) {
    await assert.rejects(s.panel.open(s.agent, target, { authorize }), /授权命令无效/)
  }
  await assert.rejects(s.panel.open(s.agent, { ...target, label: 'bad@8.8.8.8' }), /私网/)
  assert.equal(s.opens, 0)
})

test('hand-off races, invalid shell, dropped policy and premature exit all revoke without opening the gate', async () => {
  for (const bad of [({ info }) => { info.control = 'user' }, ({ info }) => { info.shell = { ...shell, path: '/tmp/zsh' } },
    ({ info }) => { info.state = 'failed' }, ({ info }) => { info.sandboxMode = 'read-only' },
    (_record, s) => { s.policy = { mode: 'read-only' } }]) {
    const s = fake()
    s.allocate = record => { touch(record.dir, 'ready'); bad(record, s) }
    await assert.rejects(s.panel.open(s.agent, target), /未能安全启动/)
    assert.deepEqual(s.closes, [['a', 't1']])
    assert.equal(s.last.info.agentReleased, undefined)
    assert.equal(existsSync(s.last.dir), false)
    await s.panel.dispose()
  }
})

test('cancel during allocation and explicit revoke while awaiting readiness close the right identity', async () => {
  for (const abort of [true, false]) {
    const s = fake()
    const stop = new AbortController()
    const wait = Promise.withResolvers()
    s.allocate = () => { wait.resolve() }
    const opening = s.panel.open(s.agent, target, { signal: stop.signal })
    const rejected = assert.rejects(opening, { name: 'AbortError' })
    await wait.promise
    assert.equal(s.panel.status(s.agent).state, 'starting')
    assert.match(s.check('t1'), /用户/)
    if (abort) stop.abort(); else await s.panel.close(s.agent)
    await rejected
    assert.deepEqual(s.closes, [['a', 't1']])
    assert.equal(existsSync(s.last.dir), false)
    assert.equal(s.panel.status(s.agent).open, false)
    await s.panel.dispose()
  }
})

test('failed cleanup is retryable and keeps privacy guard; session and dispose isolate owners', async () => {
  const s = fake(); const agent2 = makeAgent('b')
  await Promise.all([s.panel.open(s.agent, target), s.panel.open(agent2, target)])
  assert.equal(s.records.size, 2)
  s.closeError = true
  await assert.rejects(s.panel.close(s.agent), /关闭未完成/)
  assert.match(s.check('t1'), /用户/)
  assert.equal(s.panel.status(agent2).open, true)
  s.closeError = false
  await s.panel.close(s.agent)
  assert.equal(s.records.size, 1)
  await s.panel.dispose(); await s.panel.dispose()
  assert.equal(s.records.size, 0)
  assert.equal(s.guards.size, 0)
  await assert.rejects(s.panel.open(s.agent, target), /有效/)
})

test('owner manually closed the terminal in the sidebar: cleanup and reopen are idempotent', async t => {
  const s = fake(); t.after(() => s.panel.dispose())
  await s.panel.open(s.agent, target)
  await s.controller.close(s.agent, 't1')
  assert.deepEqual(s.panel.status(s.agent), { open: false })
  await s.panel.open(s.agent, target)
  assert.equal(s.panel.status(s.agent).id, 't2')
  assert.equal(s.records.size, 1)
  await s.controller.close(s.agent, 't2')
  await s.panel.close(s.agent)
  assert.equal(s.panel.status(s.agent).open, false)
})

// Run the installed system zsh with a local argv recorder substituted before launch. This NEVER
// starts an SSH connection. The optional ssh -G invocation only parses config; it has no destination I/O.
const local = existsSync(shell.path) && existsSync('/system/bin/sh') && existsSync('/system/bin/env')
test('offline system zsh executes exactly the intended argv and cannot resume a shell after exit', { skip: !local }, async t => {
  const s = fake(); t.after(() => s.panel.dispose())
  const cwd = "/home/O'Brien/$HOME/$(printf injected)/！/!history/项目"
  let exited
  s.allocate = ({ script, path, request }) => {
    assert.equal(script.split(line).length, 2)
    const offline = script.replace(line, 'printf "%s\\0" "$@"; exit 23')
    assert.equal(offline.includes('/usr/bin/ssh'), false)
    writeFileSync(path, offline)
    const process = spawn(shell.path, ['-i'], { env: { PATH: '/usr/bin:/bin:/system/bin', TERM: 'xterm', ...request.env }, cwd: '/' })
    const output = []
    process.stdout.on('data', bytes => output.push(bytes))
    process.stderr.resume()
    exited = new Promise((resolve, reject) => {
      process.once('error', reject)
      process.once('close', code => resolve({ code, text: Buffer.concat(output).toString() }))
    })
    process.stdin.end('printf MUST_NOT_RUN\n')
  }
  s.release = () => {}
  await s.panel.open(s.agent, target, { cwd })
  const { code, text } = await exited
  assert.equal(code, 23)
  assert.equal(text.includes('MUST_NOT_RUN'), false)
  const expected = sshArgs(target, inDirectory(cwd, 'exec /bin/bash --noprofile --norc -i'), true)
  assert.deepEqual(text.slice(text.indexOf('-F\0')).split('\0').slice(0, -1), expected)
  if (existsSync(SSH)) {
    const parsed = spawnSync(SSH, ['-G', ...expected], { encoding: 'utf8', timeout: 3000 })
    assert.equal(parsed.status, 0)
    assert.match(parsed.stdout, /strict(hostkeychecking) (yes|true)/i)
  }
})

test('offline PTY with DSH zsh startup: disables echo before launch; SSH accepts pairing flags',
  { skip: !local || !process.env.DSHM_SANDBOX_HOME || !existsSync(SSH) }, async t => {
    const s = fake(); t.after(() => s.panel.dispose())
    let exited
    s.allocate = ({ script, path, dir, request }) => {
      const offline = script.replace(line, `exec ${SSH} -G "$@" >/dev/null`)
      assert.notEqual(offline, script)
      assert.equal(offline.includes(line), false)
      writeFileSync(path, offline)
      // The provider temporarily owns ZDOTDIR, then restores and sources the requested one (shell-activity.ts).
      const outer = join(dir, 'dsh')
      mkdirSync(outer)
      writeFileSync(join(outer, '.zshenv'), 'ZDOTDIR="$HOME"\n[[ ! -r ${ZDOTDIR:-$HOME}/.zshenv ]] || builtin source "${ZDOTDIR:-$HOME}/.zshenv"\nexit 124\n')
      const code = `import os, subprocess, sys, termios, json, fcntl
master, slave = os.openpty()
def claim():
    os.setsid()
    fcntl.ioctl(0, termios.TIOCSCTTY, 0)
try:
    p = subprocess.run(['/usr/bin/zsh','-i'], cwd='/', stdin=slave, stdout=slave, stderr=slave, env=json.loads(sys.argv[1]), timeout=5, preexec_fn=claim)
    print('exit', p.returncode, 'echo', bool(termios.tcgetattr(slave)[3] & termios.ECHO))
    if p.returncode:
        os.set_blocking(master, False)
        print('offline diagnostics', os.read(master, 500))
finally:
    os.close(slave); os.close(master)`
      const child = spawn('python3', ['-c', code, JSON.stringify({ ...request.env, PATH: '/usr/bin:/bin:/system/bin',
        TERM: 'xterm-256color', ZDOTDIR: outer })])
      const output = []
      child.stdout.on('data', bytes => output.push(bytes))
      child.stderr.on('data', bytes => output.push(bytes))
      exited = new Promise(resolve => {
        child.once('error', () => resolve('python PTY unavailable'))
        child.once('close', () => resolve(Buffer.concat(output).toString().trim()))
      })
    }
    s.release = () => {}
    try { await s.panel.open(s.agent, target, { authorize: 'echo test' }) }
    catch (error) { t.diagnostic(String(await exited)); throw error }
    assert.equal(await exited, 'exit 0 echo False')
    assert.equal(existsSync(s.last.dir), false)
  })
