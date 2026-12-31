import assert from 'node:assert/strict'
import { test } from 'node:test'
import { EventEmitter } from 'node:events'
import { PassThrough } from 'node:stream'
import { spawnSync } from 'node:child_process'
import { createRequire } from 'node:module'
import { createServer } from 'node:net'
import { apply } from '../index.js'
import { FusionBridge } from '../src/bridge.js'
import { parseTarget, quote, inDirectory, sshArgs, fileOperation, PROBE, runSSH, SSH } from '../src/ssh.js'

const target = parseTarget('dev@192.168.0.5:2222')
const freshSignal = () => new AbortController().signal
const full = { resolve: () => ({ mode: 'danger-full-access' }) }

function fixtureOwner() {
  const effects = new Set()
  const ctx = {
    effect(start) {
      const finish = start()
      const dispose = async () => { if (effects.delete(dispose)) await finish() }
      effects.add(dispose)
      return dispose
    },
    dispose: () => Promise.all([...effects].reverse().map(fn => fn())),
  }
  return { id: 'same-name', ctx, session: {} }
}

function child() {
  const proc = Object.assign(new EventEmitter(), {
    stdin: new PassThrough(), stdout: new PassThrough(), stderr: new PassThrough(),
    exitCode: null, signalCode: null, closed: false,
    finish(code, signal = null) {
      if (this.closed) return
      this.closed = true
      this.exitCode = code
      this.signalCode = signal
      this.stdout.end(); this.stderr.end()
      this.emit('close', code, signal)
    },
    kill(signal) { queueMicrotask(() => this.finish(null, signal)) },
  })
  return proc
}

function setup() {
  const agent = fixtureOwner(), calls = []
  const state = { deny: false, fail: false }
  const policy = { resolve: () => state.deny ? { mode: 'workspace-write' } : full.resolve() }
  const bridge = new FusionBridge(policy, (to, command, tty) => {
    const process = child()
    calls.push({ to, command, tty, process })
    if (tty) {
      const marker = command.match(/fusion-[a-f0-9-]{36}/)[0]
      process.stdin.on('data', data => process.stdout.write(data))
      queueMicrotask(() => {
        process.stdout.write('Welcome\n' + marker.slice(0, 5))
        process.stdout.write(marker.slice(5) + '\x1b[32mREADY\x1b[0m')
      })
    } else {
      process.stdin.on('finish', () => {
        if (state.fail) {
          process.stderr.write('Host key verification failed.'); process.finish(255)
        } else if (command === PROBE) {
          process.stdout.write('FUSION_VM_V1\nLinux\ndev\naarch64\npython3\n'); process.finish(0)
        } else if (command.includes('python3 -I')) {
          const body = JSON.parse(process.stdin.read().toString())
          process.stdout.write(JSON.stringify({ path: body.path, revision: 'a'.repeat(64), op: body.op })); process.finish(0)
        } else if (!command.includes('hang')) {
          process.stdout.write('command output'); process.stderr.write('warning'); process.finish(7)
        }
      })
    }
    return process
  })
  const cmd = (rawInput, who = agent) => bridge.command({ rawInput, agent: who, signal: freshSignal() })
  const call = (name, args = {}, who = agent) => bridge.tool(name, args, { agent: who, signal: freshSignal() })
  async function bind(enabled = false) {
    assert.equal((await cmd('bind dev@192.168.0.5:2222')).kind, 'success')
    assert.equal(calls.length, 0)
    assert.equal((await cmd('check')).kind, 'success')
    if (enabled) assert.equal((await cmd('enable')).kind, 'success')
  }
  return { agent, bridge, cmd, call, bind, calls, state }
}

test('帮助和绑定提示使用 /fusionvm，绑定默认 SSH 端口不触发连接', async () => {
  const { cmd, calls } = setup()
  const help = await cmd('')
  assert.equal(help.kind, 'success')
  for (const action of ['bind', 'check', 'status', 'enable', 'readonly', 'off']) {
    assert.ok(help.text.includes(`/fusionvm ${action}`))
  }
  assert.match((await cmd('bind invalid')).text, /\/fusionvm bind/)
  assert.match((await cmd('bind dev@172.16.105.2')).text, /dev@172\.16\.105\.2:22.*\/fusionvm check/)
  assert.equal(calls.length, 0)
  await cmd('off')
})

test('只允许固定的私网地址、端口和私钥文件名', () => {
  assert.equal(parseTarget('dev@127.0.0.1').port, 22)
  assert.equal(parseTarget('dev@172.31.9.1', 'id_ed25519').key, 'id_ed25519')
  for (const value of ['dev@example.com', 'root@8.8.8.8', '-o@10.0.0.1', 'u@172.32.0.1', 'u@10.0.1.1:0', 'u@10.0.1.1:65536', 'dev@10.0.0.1;id']) {
    assert.throws(() => parseTarget(value))
  }
  for (const key of ['../../id', 'key.pub', '-F', 'a b']) assert.throws(() => parseTarget('dev@10.0.1.1', key))
})

test('真实 OpenSSH 离线解析非交互和 PTY 参数，禁止主机密钥自动接受', () => {
  for (const tty of [false, true]) {
    const args = sshArgs(target, 'echo ok', tty, '/tmp/fusion home')
    assert.ok(args.includes(tty ? '-tt' : '-T'))
    const result = spawnSync(SSH, ['-G', ...args], { encoding: 'utf8', timeout: 3000 })
    assert.equal(result.status, 0, result.stderr)
    for (const line of ['hostname 192.168.0.5', 'port 2222', 'batchmode yes', 'hostkeyalgorithms ssh-ed25519', 'escapechar none', 'identityagent none', 'clearallforwardings yes']) {
      assert.ok(result.stdout.includes(line), line)
    }
    assert.match(result.stdout, /stricthostkeychecking (true|yes)/)
  }
})

test('真实 SSH 子进程遇到无效的本机测试服务时安全拒绝', {timeout: 7000}, async () => {
  let accepted = false
  const server = createServer(socket => {
    accepted = true
    socket.on('error', () => {})
    socket.resume()
    socket.end('not SSH\r\n', () => socket.destroy())
  })
  await new Promise((resolve, reject) => { server.on('error', reject); server.listen(0, '127.0.0.1', resolve) })
  try {
    await assert.rejects(runSSH(parseTarget(`dev@127.0.0.1:${server.address().port}`), PROBE, { timeout: 4000 }), /SSH 连接失败/)
    assert.ok(accepted, 'SSH did not reach the isolated loopback fixture')
  } finally { await new Promise(resolve => server.close(resolve)) }
})

test('远端 shell 引号按原样传递，cwd 不能注入命令', () => {
  const input = `it's a path; $(echo changed)\n中文`
  const result = spawnSync('sh', ['-c', `printf %s ${quote(input)}`], { encoding: 'utf8', timeout: 3000 })
  assert.equal(result.stdout, input)
  assert.throws(() => inDirectory('relative', 'pwd'))
  assert.equal(inDirectory("/a'b", 'pwd'), "cd '/a'\\''b' && pwd")
})

test('绑定不联网，检查后默认只读，其他 Agent 不能继承或替换绑定', async () => {
  const { bridge, cmd, call, calls } = setup()
  assert.equal((await cmd('bind dev@192.168.0.5:2222')).kind, 'success')
  assert.equal((await cmd('enable')).kind, 'error')
  assert.equal((await cmd('bind other@192.168.0.3')).kind, 'error')
  assert.equal((await call('vm_status')).lastProbe, null)
  assert.equal(calls.length, 0)
  assert.equal((await call('vm_connect')).arch, 'aarch64')
  assert.equal((await call('vm_read', { path: '/tmp/a' })).op, 'read')
  for (const name of ['vm_exec', 'vm_write', 'vm_terminal']) await assert.rejects(call(name), /只读/)
  assert.equal((await call('vm_status', {}, fixtureOwner())).bound, false)
  await assert.rejects(call('vm_connect', {}, fixtureOwner()), /未绑定/)
  assert.equal(calls.length, 2)
  await bridge.dispose()
})

test('显式授权后执行与写入，命令失败保留退出码，探测失败回到只读', async () => {
  const { bridge, call, bind, state, calls, cmd } = setup()
  await bind(true)
  assert.match((await cmd('status')).text, /终端未打开.*\n上次验证成功/)
  const result = await call('vm_exec', { command: 'exit 7', cwd: '/work dir' })
  assert.deepEqual(result, { exitCode: 7, stdout: 'command output', stderr: 'warning', truncated: false })
  assert.ok(calls[1].command.startsWith("cd '/work dir' && exec /bin/bash"))
  assert.equal((await call('vm_write', { path: '/tmp/a', content: 'test' })).op, 'write')
  state.fail = true
  await assert.rejects(call('vm_connect'), /主机密钥.*已恢复只读/)
  assert.equal((await call('vm_status')).mode, 'readonly')
  assert.equal((await call('vm_status')).lastProbe, null)
  await bridge.dispose()
})

test('文件内容和路径只走 stdin，而非 shell 参数；拒绝无效版本和二进制内容', async () => {
  const args = { path: '/tmp/a;$(echo foo)', content: 'secret test string' }
  const run = async (cmd, { input }) => {
    assert.ok(!cmd.includes(args.path) && !cmd.includes(args.content))
    assert.deepEqual(JSON.parse(input), { ...args, op: 'write' })
    return { exitCode: 0, stdout: JSON.stringify({ path: args.path, revision: '0'.repeat(64) }) }
  }
  await fileOperation(run, 'write', args)
  await assert.rejects(fileOperation(run, 'write', { ...args, revision: 'bad' }), /revision/)
  await assert.rejects(fileOperation(run, 'write', { ...args, content: '\0' }), /UTF-8/)
})

test('持久终端只消费增量输出，阻止重复打开，撤销时关闭', async () => {
  const { cmd, call, bind, calls, bridge } = setup()
  const term = (action, extra) => call('vm_terminal', { action, waitMs: 0, ...extra })
  await bind(true)
  assert.equal((await term('open')).output, 'READY')
  await assert.rejects(term('open'), /已有终端/)
  assert.equal((await term('send', { text: 'echo hello' })).output, 'echo hello\n')
  assert.equal((await term('read')).output, '')
  const ssh = calls.at(-1).process
  ssh.stdout.write('x'.repeat(50000))
  const result = await term('read')
  assert.equal(result.truncated, true); assert.equal(result.output.length, 32768)
  await term('interrupt')
  assert.equal((await cmd('readonly')).kind, 'success')
  assert.ok(ssh.closed)
  await assert.rejects(term('send', { text: 'echo' }), /只读/)
  await bridge.dispose()
})

test('收回完全访问、销毁 Agent、卸载插件、手动关闭均回收 SSH', async () => {
  for (const mode of ['policy', 'owner', 'plugin', 'close']) {
    const { bind, bridge, call, state, calls, agent } = setup()
    await bind(true)
    await call('vm_terminal', { action: 'open', waitMs: 0 })
    if (mode === 'policy') { state.deny = true; await assert.rejects(call('vm_exec', { command: 'true' }), /完全访问/) }
    if (mode === 'owner') await agent.ctx.dispose()
    if (mode === 'plugin') await bridge.dispose()
    if (mode === 'close') await call('vm_terminal', { action: 'close' })
    assert.equal(calls.at(-1).process.closed, true, mode)
    await bridge.dispose()
  }
})

test('撤销绑定中止执行中的命令，并发请求不交错', async () => {
  const { bind, cmd, call, calls } = setup()
  await bind(true)
  const pending = assert.rejects(call('vm_exec', { command: 'hang' }), /取消/)
  await assert.rejects(call('vm_connect'), /另一项操作/)
  await cmd('off'); await pending
  assert.equal(calls.at(-1).process.closed, true)
  assert.equal((await call('vm_status')).bound, false)
})

test('一次性 SSH 同时限量 stdout 和 stderr，超时回收子进程', async () => {
  const result = await runSSH(target, 'test', { cap: 4, launch: () => {
    const proc = child()
    queueMicrotask(() => { proc.stdout.write('123456'); proc.stderr.write('e'.repeat(25000)); proc.finish(0) })
    return proc
  } })
  assert.equal(result.stdout, '1234'); assert.equal(result.stderr.length, 16384); assert.ok(result.truncated)
  const proc = child()
  await assert.rejects(runSSH(target, 'test', { timeout: 10, launch: () => proc }), /超时/)
  assert.ok(proc.closed)
})

test('本机 DSH ToolsService + CommandRuntime：注册、校验、执行与撤销', {skip: !process.env.DSH_INSTALL_DIR}, async () => {
  const resolve = createRequire(process.env.DSH_INSTALL_DIR + '/package.json').resolve
  const { Context } = await import(resolve('@deepseek-ai/cordis'))
  const { ToolsService, assertObjectJsonSchema, validateJsonSchemaValue } = await import(resolve('@deepseek-ai/dsh-tools'))
  const { CommandRuntime, parseCommand } = await import(resolve('@deepseek-ai/dsh-commands'))
  const ctx = new Context()
  ctx.provide('systemPrompt', { tools: () => () => {} })
  ctx.provide('sandboxPolicy', full)
  new ToolsService(ctx); new CommandRuntime(ctx)
  const agent = { session: { id: 'owner' }, ctx, id: 'owner' }
  ctx.provide('agents', { get: id => id === agent.id ? agent : undefined })
  try {
    apply(ctx)
    assert.ok(!ctx.commands.find(agent, 'fusion'))
    const command = ctx.commands.find(agent, 'fusionvm')
    const invoke = line => command.handler({ ...parseCommand(line), agent, signal: freshSignal() })
    assert.equal((await invoke('/fusionvm bind dev@10.0.0.2')).kind, 'success')
    for (const name of ['vm_status', 'vm_connect', 'vm_exec', 'vm_read', 'vm_write', 'vm_terminal', 'vm_profiles', 'vm_request', 'vm_service']) {
      const tool = ctx.tools.getRegistration(name)
      assertObjectJsonSchema(tool.parameters)
      await assert.rejects(tool.execute({ host: 'another' }, { agent, signal: freshSignal() }), /参数/)
    }
    const status = ctx.tools.getRegistration('vm_status')
    const result = await status.execute({ request: 'none' }, { agent, signal: freshSignal() })
    assert.equal(result.mode, 'readonly')
    assert.deepEqual(validateJsonSchemaValue(status.output.schema, result), [])
    assert.equal((await invoke('/fusionvm off')).kind, 'success')
    assert.equal((await status.execute({ request: 'none' }, { agent, signal: freshSignal() })).bound, false)
  } finally { await ctx.fiber.dispose() }
})
