import { FusionController, channel } from './src/controller.js'
import { provideVm } from './src/integration.js'
import { REQUEST_MS } from './src/requests.js'

export const inject = ['tools', 'commands', 'sandboxPolicy', 'workingDirectory', 'storageDomain', 'agents']

const string = description => ({ type: 'string', description })
const integer = description => ({ type: 'integer', description })
const path = string('虚拟机内普通文件的绝对路径。显式设置工作区映射时，也接受映射目录内的相对路径。')
const cwd = string('虚拟机内的绝对目录；显式配置映射时默认进入映射目录并允许相对路径，否则默认登录目录。')

const definitions = [
  ['vm_status', '查本会话的融合 Linux 连接、权限和上次检测；默认未验证时请求只读连接。', {
    request: { type: 'string', enum: ['auto', 'none', 'read', 'execute'], description: '仅查状态用 none；需等待指定权限用 read 或 execute。' },
  }],
  ['vm_request', '任务需要融合虚拟机时优先调用。按用户预授权连接指定目标，否则等待用户操作，人工等待最长 3 分钟。ready 后核对目标继续原任务，否则告知用户并暂停，勿改在本机执行。', {
    mode: { type: 'string', enum: ['read', 'execute'], description: '仅查阅用 read；默认 execute。' },
    reason: string('给用户的简短用途，单行最多 120 字，勿含命令或敏感信息。'),
  }],
  ['vm_profiles', '管理本配置共享的虚拟机连接档案，仅处理地址、密钥文件名和目录等非秘密信息。仅在用户要求时更新或删除；不会发起连接、授权或切换执行位置。', {
    action: { type: 'string', enum: ['list', 'save', 'remove'] }, id: string('更新和删除时使用档案 ID。'),
    name: string('显示名称，默认使用地址。'), address: string('保存时必填，格式 用户名@私网IPv4[:端口]。'),
    key: string('仅填 SSH 密钥文件名。不可传密码、私钥或路径。'),
    localRoot: string('可选，本机会话目录的绝对路径，必须与 remoteRoot 成对设置。'),
    remoteRoot: string('对应的 Linux 绝对目录。仅做路径转换，不同步内容。'),
  }, ['action']],
  ['vm_connect', '复检当前 SSH 目标；失败则恢复只读并关闭终端、清理托管服务。未绑定时请求只读连接。', {}],
  ['vm_exec', '在已授权的融合 Linux 虚拟机中运行一次 Bash 命令。返回退出码及限长输出；超时不保证远端已停止。', {
    command: string('Bash 命令，最多 32 KiB。不要放入凭据。'), cwd, timeoutMs: integer('1000–300000，默认 30000。'),
  }, ['command']],
  ['vm_read', '分页读取融合虚拟机中的 UTF-8 文本及全文件 revision。最多 256 KiB，勿读取敏感信息。', {
    path, offset: integer('从 0 开始的字符位置；翻页用上次的 nextOffset，null 表示读完。'),
  }, ['path']],
  ['vm_write', '在已授权的融合虚拟机原子写入完整 UTF-8 文本。默认仅新建；覆盖前请读完文件并核对版本。', {
    path, content: string('完整新内容，最多 256 KiB。'), revision: string('替换已有文件时必填 vm_read 返回的最新 revision。'),
  }, ['path', 'content']],
  ['vm_terminal', '操作当前会话独享的持久 SSH 终端。返回未读输出而非命令完成信号。勿提交密码；空闲 15 分钟断开。', {
    action: { type: 'string', enum: ['open', 'send', 'read', 'interrupt', 'close'] }, cwd,
    text: string('仅 send 必填，最多 8 KiB。'), submit: { type: 'boolean', description: '仅 send 使用；默认追加换行。' },
    waitMs: integer('取回输出前等待 0–5000 毫秒，默认 250，read 默认 0。'),
  }, ['action']],
  ['vm_service', '管理本会话的 Linux 后台服务。启动需 name 和前台命令；其余除 list 外需 id。断开或撤权时尝试停止。日志可能含敏感信息。', {
    action: { type: 'string', enum: ['start', 'list', 'status', 'logs', 'stop', 'restart'] },
    name: string('简单名称，最多 64 字。'), command: string('Bash，最多 32 KiB。不要加 &、自守护或传凭据。'), cwd,
    id: string('服务 ID，不是进程号。'), maxChars: integer('仅 logs，尾部 1–32768 字，默认 4096。'),
  }, ['action']],
]

// Raw DSH tool registrations validate inputs here as well as declaring JSON Schema.
function validate(args, properties, required) {
  if (!args || typeof args !== 'object' || Array.isArray(args)) throw new Error('工具参数应是对象。')
  for (const key of required) if (!Object.hasOwn(args, key)) throw new Error(`缺少参数 ${key}。`)
  for (const [key, value] of Object.entries(args)) {
    if (!Object.hasOwn(properties, key)) throw new Error('存在未支持的参数。')
    const spec = properties[key]
    if (spec.type === 'integer' ? !Number.isSafeInteger(value) : typeof value !== spec.type) throw new Error(`${key} 类型不正确。`)
    if (spec.enum && !spec.enum.includes(value)) throw new Error(`${key} 不在可选范围内。`)
  }
}

export function apply(ctx) {
  const bridge = new FusionController(ctx)
  ctx.effect(() => () => bridge.dispose(), 'fusion-vm.dispose')
  ctx.on('session/event', (session, event) => {
    // A background service must not depend on another tool call to notice a
    // permission downgrade. Do not inspect unrelated session event data.
    if (event.type === 'sandbox/mode' && event.data.mode !== 'danger-full-access') bridge.restrict(session)
    if (event.type === 'working-directory/change' ||
        (event.type === 'permission/preset' && event.data.preset !== 'danger-full-access') ||
        (event.type === 'approval/policy' && event.data.policy !== 'never')) bridge.restrict(session, true)
  })
  ctx.inject(['connection', 'webServer'], scope => {
    scope.connection.rpc.handle(channel, (method, payload, signal, peer) => bridge.rpc(method, payload, signal, peer))
  })
  ctx.effect(() => ctx.commands.register({
    name: 'fusionvm', description: '连接融合开发引擎，也可点击输入框下带状态点的终端图标配置 Linux 虚拟机。',
    input: { hint: 'bind 用户名@私网IPv4[:端口] [密钥文件名] | check | status | enable | readonly | off' },
    recordInput: false, handler: invocation => bridge.command(invocation),
  }))
  const registered = new Map()
  for (const [name, description, properties, required = []] of definitions) {
    const definition = {
      name, description, host: 'independent', timeoutMs: name === 'vm_exec' ? 310000 : name === 'vm_profiles' ? 40000 : REQUEST_MS + 45000,
      parameters: { type: 'object', properties, required, additionalProperties: false },
      output: {
        schema: { type: 'object', additionalProperties: true },
        render: (_args, result) => [{ type: 'text', text: JSON.stringify(result) }],
      },
      async execute(args, exec) {
        validate(args, properties, required)
        return bridge.agentCall(name, args, exec)
      },
    }
    ctx.effect(() => ctx.tools.register(definition))
    registered.set(name, definition)
  }
  provideVm(ctx, registered)
}
