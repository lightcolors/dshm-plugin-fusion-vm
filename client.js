window.__ModuleLoader__.load({
  id: '@lightcolors/dshm-plugin-fusion-vm',
  factory(require) {
    const React = require('react')
    const { createElement: h, useState, useEffect, useRef, useSyncExternalStore } = React
    const channel = '/fusion-vm'
    const slot = 'conversation.composer.dock'
    const namespace = 'fusion-vm'
    const hostCheck = 'ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub'
    const zh = {
      panelTitle: '融合开发引擎 · Linux 虚拟机',
      title: 'Linux 虚拟机', session: '当前会话', close: '关闭', refresh: '刷新状态', loading: '正在读取连接信息…',
      offline: '管理服务未连接，请确认 DSHM 已重启，然后重试。', failed: '操作失败，请检查连接后重试。',
      waitRead: '助手正在等待你连接虚拟机', waitExecute: '助手正在等待你授权执行', reason: '请求原因：',
      requestRead: '请为本会话选择并连接虚拟机。只读即可，无需授权执行。',
      requestExecute: '连接后请核对账号和权限。点击「授权助手使用虚拟机」即生效，不会自动重放原命令。',
      waitUntil: '等待至', decline: '拒绝请求', declineClose: '关闭并拒绝本次请求', declineHelp: '关闭即拒绝本次请求，不撤销已有权限。',
      declineFailed: '未能确认拒绝。请重试，或仅关闭面板并等待请求超时。', closeOnly: '仅关闭面板',
      readReady: '已满足只读请求，无需再授权。', executeReady: '已授权，助手可以核对目标后继续。',
      waitEnded: '本次请求已结束，未自动执行命令。', waitExpired: '本次请求已超时，未自动执行命令。',
      idle: '未连接', waiting: '待配对', verifying: '检测中', verified: '已验证', unverified: '待检测', blocked: '已暂停',
      checkFailed: '检测失败', unavailable: '管理服务离线', linuxBash: 'Linux Bash',
      working: '正在处理…', saved: '已保存连接。', removed: '已删除连接档案。', next: '下一步', back: '返回修改',
      profiles: '已保存的连接', fresh: '新建连接', newProfile: '新建', name: '连接名称（可选）', useAddress: '默认使用连接地址',
      edit: '编辑', editProfile: '编辑连接', chooseProfile: '请选择要连接的虚拟机。', reviewMapping: '这个连接使用了其他工作区，请点「编辑」确认目录。',
      missingProfile: '这份连接档案已不存在。请重新选择或新建连接。',
      host: '虚拟机 IP', port: '端口', user: 'Linux 用户名', userHint: '登录虚拟机的账号', addressNeeded: '请填写 Linux 用户名、私网 IPv4 地址和端口。',
      intro: '直连时，在虚拟机里运行 hostname -I 核对 IP。已配置 SSH 的 localhost 转发时，填 127.0.0.1。端口与虚拟机 SSH 一致（默认 22）。无需输入密码。',
      options: '密钥与工作区映射', key: 'SSH 密钥文件名', keyHelp: '默认使用 DSHM 专用密钥；也可填写已有的 Ed25519 文件名，不含路径或 .pub。',
      chooseKey: '选择已有密钥', keyDefault: '默认专用密钥', noKeys: '未找到可用的 Ed25519 密钥对。连接时可生成专用密钥。',
      paths: 'Linux 工作目录（可选）', pathsHint: '留空使用 Linux 用户主目录', current: '本机工作区',
      mappingHelp: '只转换工作目录，不复制或同步文件。请确保 Linux 目录已存在。', otherPath: '此档案原来用于其他工作区。要在这里使用，请确认下面的新映射。',
      useHere: '改用当前工作区', remember: '保存到当前 DSHM 配置', save: '仅保存', update: '更新档案', delete: '删除',
      deleteAsk: '删除档案会撤销关联的自动授权并断开相关自动连接。密钥、主机信任和虚拟机中的公钥授权会保留。', connect: '连接', connectSave: '保存并连接',
      editAccess: '保存更改会撤销此档案的自动授权，并断开相关自动连接。',
      readScope: '连接后默认只读', readWarning: '助手可读取该账号能访问的文本，结果会进入对话。未开启自动授权时，执行命令和写入文件需另行授权。',
      pairing: '首次连接', create: '生成专用密钥', noKey: '未找到专用密钥。将在 DSHM 私有目录创建无口令的 Ed25519 密钥，不会覆盖已有文件。',
      missingKey: '未找到所选密钥。请返回检查文件名，或改用默认专用密钥。', clientKey: '本机公钥指纹', hostKey: '虚拟机主机指纹 · Ed25519',
      trustTitle: '核对虚拟机身份', trustHelp: '在融合开发引擎的 Linux 控制台执行这条只读命令，比较输出中的 SHA256 指纹。不一致请返回。',
      checked: '我已在虚拟机控制台核对，主机指纹完全一致', trust: '信任此主机并连接', trustScope: '将为这个地址与端口保存主机信任，供以后连接使用。',
      authTitle: '让虚拟机接受本机公钥', authHelp: '公钥登录尚未成功。先核对上方账号，确认后在原生终端为它添加此公钥。以后连接无需再次输入密码。',
      password: '仅在原生终端出现对应账号的 password: 提示后输入 Linux 密码。输入不会回显，请勿发到聊天中。同一会话的其他窗口也能看到终端。完成后回到这里重新检测。',
      authorize: '在终端授权公钥', manual: '不能用密码？改用虚拟机控制台', consoleHelp: '在对应账号的 Linux 控制台粘贴并执行。命令会再次核对主机指纹，然后添加本机公钥。',
      retry: '重新检测', copy: '复制命令', copied: '已复制，请在虚拟机控制台粘贴。', copyFail: '无法访问剪贴板，请选中下方命令手动复制。',
      retryHelp: '确认虚拟机已启动、SSH 服务正在监听，并检查地址和密钥。', dismiss: '取消',
      noPython: '未检测到 Python 3，无法使用文件工具或启动、重启后台服务。', last: '上次验证', recent: '显示最近检测结果，不代表连接持续在线。',
      terminal: '打开 Linux 终端', terminalOpen: '原生终端已打开', closeTerminal: '关闭终端', openHelp: '在 DSHM 侧栏中操作。打开终端不会授权助手执行命令。',
      authDone: '授权终端已退出，请点「重新检测」验证公钥登录。', authFailed: '授权未完成。请核对账号和密码，或改用虚拟机控制台。',
      terminalFailed: '上次终端异常退出，请检查 Linux 目录和 SSH 连接。', terminalUnknown: '无法确认终端状态，请在侧栏检查后刷新。',
      access: '本会话的助手权限', readonly: '只读', enabled: '已授权', enable: '授权助手使用虚拟机', restrict: '恢复只读',
      grantHelp: '仅限本会话。助手可用上方账号执行任意 Linux 命令、写入文件、使用独立终端和管理后台服务，范围不限于工作目录。工具结果会进入对话，包括助手读取的服务日志。',
      grantedHelp: '直接告诉助手要做什么即可。助手可自行选择目录、执行命令和写入文件，无需你打开终端。',
      chat: '回到对话', advanced: '高级设置',
      restrictAsk: '助手仍可读取文本，但不能再通过插件执行命令或写文件。此会话的 SSH 终端将关闭，Bash 将切回本机。将尽力停止托管服务，远端进程仍可能继续运行。',
      services: '后台服务', serviceLogs: '查看日志', refreshLogs: '刷新日志', hideLogs: '收起日志', noLogs: '暂无日志。', truncated: '仅显示最近一段日志。',
      serviceStarting: '启动中', serviceRunning: '运行中', serviceStopping: '停止中', serviceStopped: '已停止', serviceExited: '已退出', serviceFailed: '失败', serviceUnknown: '状态未知',
      serviceStart: '启动', serviceEnd: '结束', serviceExit: '退出码', serviceUpdated: '服务状态已更新。', serviceUncertain: '无法确认远端状态。请先核对虚拟机中的进程。',
      serviceChanged: '无法确认服务操作结果。请刷新并核对当前权限和服务状态。',
      serviceStop: '停止', serviceRestart: '重启', stopAsk: '停止此服务会中断正在处理的任务。', restartAsk: '将重新执行此服务的原启动命令，当前进程会停止，旧日志会清空。',
      backend: '助手的默认 Bash 环境', local: '本机（默认）', linux: 'Linux 虚拟机', route: '切换到 Linux', restore: '切回本机',
      localHelp: '保持本机即可。授权后，助手仍可按需在虚拟机里运行命令。只有希望 Bash 默认在 Linux 中运行时才需切换。',
      linuxHelp: '本会话后续的 Bash 命令在 Linux 中运行。切回本机不会撤销已授予的虚拟机权限。',
      remoteFolder: 'Linux 起始目录', scope: '切换只影响本会话后续的 Bash 命令，不改变文件工具或其他会话。',
      routeAsk: '后续 Bash 命令将通过 SSH 在下方 Linux 目录执行。现有任务不会迁移。连接失败会报错，不会自动改在本机运行。',
      noMap: '映射不可用。请断开后检查本机工作区和 Linux 目录。', needEnable: '如需切换，请先授权助手使用虚拟机。',
      checkFirst: '尚未验证连接，请先点「重新检测」。',
      resume: '本会话之前已选用 Linux Bash。重新授权会恢复暂停的 Linux Bash，也可以先切回本机。',
      paused: 'Linux Bash 已暂停，不会回落到本机。请重新检测并授权，或主动切回本机。',
      unbound: '虚拟机连接已解除，Linux Bash 已暂停。请先切回本机，再重新连接并授权。',
      disconnect: '断开连接', revokeAsk: '将关闭此会话的 SSH 终端并恢复本机 Bash。将尽力停止托管服务，远端进程仍可能继续运行。', confirm: '确认',
      active: '本会话有操作正在进行，请稍后刷新。', onlyOwner: '请在完全访问的主会话中管理连接。',
      autoTitle: '按需自动连接并授权', autoOn: '已开启', autoOff: '已关闭',
      autoScope: '仅限当前 DSH 配置下的完全访问主会话。需要虚拟机时自动连接指定档案，只读请求保持只读，不切换默认 Bash。',
      autoProfile: '可信连接档案', autoChoose: '选择已配对的虚拟机', autoAccount: '登录账号与地址', autoAll: '所有工作区（未设置映射）',
      autoEmpty: '还没有连接档案。请在会话输入框下方打开虚拟机面板，保存档案并完成配对，再回来刷新。',
      autoAccess: '请求执行权限时不再询问。助手可用该账号执行任意 Linux 命令、写入文件、使用独立终端和管理后台服务，不限于工作目录。工具结果和读取的服务日志会进入对话。',
      autoWorkspace: '适用工作区', autoPaused: '已暂停，关闭未保存。请在重启前重试关闭。',
      autoRevoke: '更换档案前请先关闭。关闭或修改、删除所选档案，会撤销本配置下所有自动授权，断开相关连接、关闭终端并尝试停止托管服务。远端进程可能继续运行。',
      autoUnknown: '未收到保存结果。请核对当前状态，不要重复提交。',
      autoEnable: '验证并开启', autoDisable: '关闭自动授权', autoCheck: '正在验证 SSH 连接…',
    }
    const en = {
      panelTitle: 'Fusion Linux VM',
      title: 'Linux VM', session: 'This session', close: 'Close', refresh: 'Refresh status', loading: 'Loading connection…',
      offline: 'Management service unavailable. Restart DSHM and try again.', failed: 'Operation failed. Check the connection and retry.',
      waitRead: 'The agent is waiting for a VM connection', waitExecute: 'The agent is waiting for command access', reason: 'Reason: ',
      requestRead: 'Choose and connect a VM for this session. Read-only access is enough.',
      requestExecute: 'After connecting, review the account and permissions. Clicking “Allow the agent to use this VM” grants access immediately. The original command will not replay automatically.',
      waitUntil: 'Waiting until', decline: 'Decline request', declineClose: 'Close and decline this request', declineHelp: 'Closing declines this request but keeps existing permissions.',
      declineFailed: 'Could not confirm the decline. Retry, or close the panel and let the request expire.', closeOnly: 'Close panel only',
      readReady: 'Read-only access is ready. No further approval is needed.', executeReady: 'Access granted. The agent can check the target and continue.',
      waitEnded: 'This request ended. No command was run automatically.', waitExpired: 'This request expired. No command was run automatically.',
      idle: 'Not connected', waiting: 'Pairing', verifying: 'Checking', verified: 'Verified', unverified: 'Not verified', blocked: 'Paused',
      checkFailed: 'Check failed', unavailable: 'Manager offline', linuxBash: 'Linux Bash',
      working: 'Working…', saved: 'Connection saved.', removed: 'Profile deleted.', next: 'Next', back: 'Back to settings',
      profiles: 'Saved connections', fresh: 'New connection', newProfile: 'New', name: 'Name (optional)', useAddress: 'Defaults to the address',
      edit: 'Edit', editProfile: 'Edit connection', chooseProfile: 'Choose a VM to connect to.', reviewMapping: 'This connection uses another workspace. Choose Edit to review its folders.',
      missingProfile: 'This profile no longer exists. Select another connection or create a new one.',
      host: 'VM IP', port: 'Port', user: 'Linux username', userHint: 'VM login account', addressNeeded: 'Enter a Linux username, private IPv4 address and port.',
      intro: 'Run hostname -I in the VM to check its IP. For localhost SSH forwarding, use 127.0.0.1 instead. Use the VM’s SSH port (default 22). No password is needed here.',
      options: 'SSH key and workspace mapping', key: 'SSH key filename', keyHelp: 'Use the dedicated DSHM key or the name of an existing Ed25519 key. No path or .pub suffix.',
      chooseKey: 'Choose existing key', keyDefault: 'Default dedicated key', noKeys: 'No eligible Ed25519 pair found. You can generate a dedicated key when connecting.',
      paths: 'Linux working directory (optional)', pathsHint: 'Defaults to the Linux home directory', current: 'Local workspace',
      mappingHelp: 'Only paths are translated. Files are not copied or synced. The Linux directory must already exist.', otherPath: 'This profile belongs to another workspace. Confirm the new mapping to use it here.',
      useHere: 'Use this workspace', remember: 'Save in this DSHM profile', save: 'Save only', update: 'Update profile', delete: 'Delete',
      deleteAsk: 'Deleting this profile revokes its automatic access and disconnects affected sessions. Keys, host trust and public key access on the VM will remain.', connect: 'Connect', connectSave: 'Save and connect',
      editAccess: 'Saving changes revokes automatic access for this profile and disconnects affected sessions.',
      readScope: 'Read-only by default', readWarning: 'The agent can read text accessible to this account. Results enter the chat. Commands and writes require separate approval unless automatic access is enabled.',
      pairing: 'First connection', create: 'Generate dedicated key', noKey: 'Create an unencrypted Ed25519 key in DSHM private storage. Existing keys are never replaced.',
      missingKey: 'Key not found. Check the filename or use the default key.', clientKey: 'Local public key fingerprint', hostKey: 'VM host fingerprint · Ed25519',
      trustTitle: 'Verify the VM identity', trustHelp: 'Run this read-only command in the Fusion Linux console. Compare the SHA256 value. Go back if it differs.',
      checked: 'I checked the VM console and the host fingerprint matches exactly', trust: 'Trust host and connect', trustScope: 'This host key will be saved for this address and port.',
      authTitle: 'Authorize your public key', authHelp: 'Key login did not succeed. Check the account above, then use the native terminal to add this public key for future passwordless logins.',
      password: 'Enter your Linux password only at the matching account’s password: prompt in the native terminal. Input is hidden. Other windows of this session can see the terminal. Never send a password in chat. Return here to retry.',
      authorize: 'Authorize key in terminal', manual: 'No password login? Use the VM console', consoleHelp: 'Paste and run in the correct account’s Linux console. The command checks the host fingerprint before adding your public key.',
      retry: 'Check again', copy: 'Copy command', copied: 'Copied. Paste in the VM console.', copyFail: 'Clipboard unavailable. Select the command below and copy it manually.',
      retryHelp: 'Check that the VM and SSH server are running, then check the address and key.', dismiss: 'Cancel',
      noPython: 'Python 3 not detected. VM file tools and service starts or restarts are unavailable.', last: 'Last verified', recent: 'This is the latest check, not a continuous connection.',
      terminal: 'Open Linux terminal', terminalOpen: 'Native terminal open', closeTerminal: 'Close terminal', openHelp: 'Use the DSHM sidebar. Opening this terminal does not grant the agent command access.',
      authDone: 'Authorization terminal exited. Check again to verify public-key login.', authFailed: 'Authorization did not finish. Check the account and password or use the VM console.',
      terminalFailed: 'The last terminal exited with an error. Check the Linux folder and SSH connection.', terminalUnknown: 'Terminal status unavailable. Check the sidebar and refresh.',
      access: 'Agent access in this session', readonly: 'Read only', enabled: 'Authorized', enable: 'Allow the agent to use this VM', restrict: 'Return to read only',
      grantHelp: 'In this session only, the agent can run arbitrary Linux commands, write files, use a separate terminal and manage background services as the account above. Access is not limited to the working folder. Tool results, including service logs the agent reads, enter the chat.',
      grantedHelp: 'Just describe the task in chat. The agent can choose folders, run commands and write files without you opening a terminal.',
      chat: 'Back to chat', advanced: 'Advanced settings',
      restrictAsk: 'The agent can still read text, but can no longer run commands or write files through this plugin. SSH terminals will close and Bash will return to this device. We will try to stop managed services, but remote processes may keep running.',
      services: 'Background services', serviceLogs: 'View logs', refreshLogs: 'Refresh logs', hideLogs: 'Hide logs', noLogs: 'No log output yet.', truncated: 'Only the latest log output is shown.',
      serviceStarting: 'Starting', serviceRunning: 'Running', serviceStopping: 'Stopping', serviceStopped: 'Stopped', serviceExited: 'Exited', serviceFailed: 'Failed', serviceUnknown: 'Unknown',
      serviceStart: 'Started', serviceEnd: 'Ended', serviceExit: 'Exit code', serviceUpdated: 'Service status updated.', serviceUncertain: 'Remote status is unknown. Check the process on the VM first.',
      serviceChanged: 'Could not confirm the service operation. Refresh and check current access and service status.',
      serviceStop: 'Stop', serviceRestart: 'Restart', stopAsk: 'Stopping this service interrupts work in progress.', restartAsk: 'Run the original start command again. This stops the current process and clears previous logs.',
      backend: 'Default Bash environment', local: 'This device (default)', linux: 'Linux VM', route: 'Switch to Linux', restore: 'Switch to local',
      localHelp: 'You can keep Bash local. Once authorized, the agent can use the VM as needed. Switch only to run Bash on Linux by default.',
      linuxHelp: 'Future Bash commands in this session run on Linux. Switching back does not revoke existing VM permissions.',
      remoteFolder: 'Linux starting folder', scope: 'Only future Bash commands in this session change. File tools and other sessions are unaffected.',
      routeAsk: 'Future Bash calls will use SSH in the Linux folder below. Existing jobs will not move. A connection error will not rerun a command locally.',
      noMap: 'Mapping unavailable. Disconnect and check both workspace paths.', needEnable: 'To switch, first allow the agent to use this VM.',
      checkFirst: 'Connection not verified. Choose Check again first.',
      resume: 'You previously selected Linux Bash for this session. Granting access resumes Linux Bash unless you switch back to this device first.',
      paused: 'Linux Bash is paused. No local fallback. Check and authorize again or explicitly switch back.',
      unbound: 'The VM is disconnected and Linux Bash is paused. Switch back to this device, then reconnect and authorize the agent.',
      disconnect: 'Disconnect', revokeAsk: 'Close SSH terminals for this session and restore local Bash. We will try to stop managed services, but remote processes may keep running.', confirm: 'Confirm',
      active: 'A session operation is in progress. Refresh in a moment.', onlyOwner: 'Manage connections from a full-access primary session.',
      autoTitle: 'Connect and grant access on demand', autoOn: 'On', autoOff: 'Off',
      autoScope: 'Only full-access primary sessions in this DSH profile can connect automatically to this VM. Read requests stay read-only. The default Bash environment stays unchanged.',
      autoProfile: 'Trusted connection profile', autoChoose: 'Choose a paired VM', autoAccount: 'Account and address', autoAll: 'All workspaces (no mapping)',
      autoEmpty: 'No saved connections. Open the VM panel below the composer, save a profile and finish pairing, then refresh here.',
      autoAccess: 'Execution requests will not prompt you. The agent can run arbitrary Linux commands, write files, use a separate terminal and manage background services as this account, beyond the working folder. Tool results and any service logs it reads enter the chat.',
      autoWorkspace: 'Applies to', autoPaused: 'Paused. Could not save. Try turning it off again before restarting.',
      autoRevoke: 'Turn this off before switching profiles. Turning it off, editing or deleting the selected profile revokes all automatic access in this DSH profile, closes affected connections and terminals, and attempts to stop managed services. Remote processes may keep running.',
      autoUnknown: 'No confirmation received. Check the current status before trying again.',
      autoEnable: 'Verify and enable', autoDisable: 'Turn off automatic access', autoCheck: 'Verifying SSH connection…',
    }
    // DSH 0.4 plugin UI: adapt the primitives locally, not via private Client
    // imports. Either slot can mount alone, including in a different document.
    const controlStyles = `
:is(.fvm-dialog,.fvm-policy){
  --fv-ink:var(--dsw-alias-label-primary);--fv-muted:var(--dsw-alias-label-secondary);
  --fv-paper:var(--dsw-alias-bg-layer-1);--fv-edge:var(--dsw-alias-border-l2);
  --fv-soft:var(--dsw-alias-interactive-bg-hover,var(--fv-paper));
  font:inherit;font-size:14px;line-height:22px;color:var(--fv-ink);overflow-wrap:anywhere
}
:is(.fvm-dialog,.fvm-policy) *{box-sizing:border-box;min-width:0}
.fvm-button{
  box-sizing:border-box;display:inline-flex;align-items:center;justify-content:center;gap:4px;
  min-height:36px;max-width:100%;padding:0 14px;border:none;border-radius:12px;cursor:pointer;
  font:inherit;font-size:14px;line-height:22px;color:var(--dsw-alias-label-primary);background:transparent;
  white-space:normal;overflow-wrap:anywhere
}
.fvm-button:disabled{cursor:not-allowed;opacity:.4}
.fvm-button.fv-outline{border:.5px solid transparent;box-shadow:inset 0 0 0 .5px var(--dsw-alias-border-l3,var(--fv-edge))}
.fvm-button.fv-primary{background:var(--dsw-alias-button-primary-fill,var(--dsw-alias-brand-primary));color:var(--dsw-alias-label-primary-foreground,var(--dsw-alias-bg-base))}
.fvm-button.fv-ghost,.fvm-button.fv-icon{min-height:28px;padding:0 10px;border-radius:8px;font-size:12px;line-height:18px}
.fvm-button.fv-icon{flex:none;width:28px;padding:0;color:var(--fv-muted)}
.fvm-button.fv-danger{color:var(--dsw-alias-state-error-primary)}
.fvm-button.fv-grant{background:color-mix(in srgb,var(--dsw-alias-state-error-primary) 78%,var(--fv-ink))}
@media(hover:hover){
  .fvm-button:hover:not(:disabled){background:var(--dsw-alias-interactive-bg-hover,var(--dsw-alias-bg-layer-2))}
  .fvm-button.fv-danger:hover:not(:disabled){background:var(--dsw-alias-interactive-bg-hover-danger,var(--fv-soft))}
  .fvm-button.fv-primary:hover:not(:disabled){background:var(--dsw-alias-button-primary-hover,var(--fv-ink))}
  .fvm-button.fv-grant:hover:not(:disabled){background:color-mix(in srgb,var(--dsw-alias-state-error-primary) 68%,var(--fv-ink))}
}
.fvm-button:not(.fv-primary):active:not(:disabled){background:var(--dsw-alias-interactive-bg-active,var(--dsw-alias-bg-layer-2))}
.fvm-field{display:flex;flex-direction:column;gap:6px;font-size:13px;font-weight:500;color:var(--fv-ink)}
.fvm-input,.fvm-config{width:100%;border:.5px solid var(--dsw-alias-border-l4,var(--fv-edge));border-radius:12px;background:var(--fv-paper);color:var(--fv-ink);font:inherit;font-size:14px;line-height:22px;font-weight:400}
.fvm-input{height:32px;padding:0 8px}
.fvm-input::placeholder{color:var(--dsw-alias-label-tertiary,var(--fv-muted))}
.fvm-config{padding:6px 12px;background:var(--dsw-alias-bg-layer-3,var(--fv-paper));text-overflow:ellipsis}
select.fvm-config{cursor:pointer}
:is(.fvm-config,.fvm-input):focus{border-color:var(--dsw-alias-state-business-primary,var(--dsw-alias-brand-primary))}
.fvm-checkbox{display:inline-flex;align-items:center;gap:8px;font-size:14px;line-height:20px;cursor:pointer}
.fvm-checkbox>span{position:relative;display:inline-flex;flex:none}
.fvm-checkbox input,.fvm-radio{appearance:none;flex:none;width:16px;height:16px;margin:0;cursor:inherit;border:.5px solid var(--dsw-alias-border-l4,var(--fv-edge));border-radius:4px;background:var(--fv-paper)}
.fvm-checkbox input:checked{background:var(--dsw-alias-button-primary-fill,var(--fv-ink));border-color:transparent}
.fvm-checkbox svg{position:absolute;inset:0;margin:auto;visibility:hidden;pointer-events:none;color:var(--dsw-alias-label-primary-foreground,var(--dsw-alias-bg-base))}
.fvm-checkbox input:checked+svg{visibility:visible}
.fvm-radio{border-radius:50%}
.fvm-radio:checked{border:5px solid var(--dsw-alias-button-primary-fill,var(--fv-ink))}
.fvm-checkbox:has(:disabled),.fv-card:has(.fvm-radio:disabled),.fvm-input:disabled,.fvm-config:disabled{opacity:.5;cursor:not-allowed}
:is(.fvm-dialog,.fvm-policy) .fv-pill{display:inline-flex;align-items:center;gap:4px;min-height:24px;padding:0 8px;border-radius:999px;font-size:12px;line-height:18px;color:var(--fv-muted);background:var(--dsw-alias-bg-layer-2)}
.fvm-progress{flex:none;width:100%;height:5px;accent-color:var(--dsw-alias-brand-primary)}
.fvm-trigger:focus-visible,:is(.fvm-dialog,.fvm-policy) :is(button,input,select,textarea,summary,[tabindex]):focus-visible{outline:2px solid var(--dsw-alias-state-business-primary,var(--dsw-alias-brand-primary));outline-offset:2px}
@media(pointer:coarse){
  .fvm-input,.fvm-config{font-size:16px;height:auto;min-height:40px}
  .fvm-button:not(.fvm-trigger),.fvm-checkbox{min-height:40px}
  .fvm-button.fv-icon{width:40px}
}
@media(forced-colors:active){
  .fvm-checkbox input,.fvm-radio{appearance:auto;border:revert}
  .fvm-checkbox input:checked+svg{visibility:hidden}
  .fvm-button{border:1px solid currentColor}
}
`
    const styles = controlStyles + `
.fvm-button.fvm-trigger{flex:none;gap:2px;width:32px;min-height:24px;padding:0;border-radius:8px;color:var(--dsw-alias-label-tertiary,inherit)}
@media(pointer:coarse){.fvm-button.fvm-trigger{width:40px;min-height:32px}}
.fvm-dot{display:inline-block;position:relative;flex:none;width:10px;height:10px;color:var(--dsw-alias-state-idle-primary)}
.fvm-dot::after{content:'';position:absolute;inset:20%;border-radius:50%;background:currentColor}
.fvm-dot[data-phase=verified]{color:var(--dsw-alias-state-success-primary)}
.fvm-dot[data-phase=waiting],.fvm-dot[data-phase=unverified]{color:var(--dsw-alias-state-warn-primary)}
.fvm-dot[data-phase=verifying]{color:var(--dsw-alias-brand-primary)}
.fvm-dot[data-phase=verifying]::after{inset:0;border:1.5px solid currentColor;border-inline-end-color:transparent;background:none;animation:fvm-spin 1.5s linear infinite}
@keyframes fvm-spin{to{transform:rotate(360deg)}}
@media(prefers-reduced-motion:reduce){.fvm-dot[data-phase=verifying]::after{animation:none}}
.fvm-dot[data-phase=blocked],.fvm-dot[data-phase=checkFailed],.fvm-dot[data-phase=unavailable]{color:var(--dsw-alias-state-error-primary)}
.fvm-dialog{box-sizing:border-box;padding:0;margin:auto;width:min(520px,calc(100vw - 48px));max-width:100%;max-height:min(calc(100dvh - 48px),850px);background:var(--dsw-alias-bg-layer-2);border:0;border-radius:28px;overflow:hidden;text-align:start;overscroll-behavior:contain;box-shadow:0 16px 56px var(--dsw-alias-bg-mask-1,var(--fv-edge))}
.fvm-dialog[open]{display:flex;flex-direction:column}
.fvm-dialog::backdrop{background:var(--dsw-alias-bg-mask-1,var(--dsw-alias-border-l2))}
.fvm-dialog .fv-head,.fvm-dialog .fv-row,.fvm-dialog .fv-controls{display:flex;align-items:center;gap:8px;flex-wrap:wrap}
.fvm-dialog .fv-head,.fvm-dialog .fv-row{justify-content:space-between}
.fvm-dialog .fv-head{padding:22px 24px 12px;flex:none}
.fvm-dialog .fv-head .fv-controls{gap:3px}
.fvm-dialog .fv-head .fv-pill{margin-inline-end:6px}
.fvm-dialog .fv-head h2{display:flex;align-items:center;gap:8px;margin:0;font-size:16px;line-height:24px;font-weight:500}
.fvm-dialog .fv-body,.fvm-dialog .fv-stack,.fvm-dialog form,.fvm-dialog section{display:flex;flex-direction:column;gap:14px}
.fvm-dialog .fv-body{padding:8px 24px 24px;overflow:auto;min-height:0;overscroll-behavior:contain}
.fvm-dialog section{gap:10px;background:var(--fv-soft);border:1px solid var(--dsw-alias-border-l1);border-radius:12px;padding:14px}
.fvm-dialog .fv-body>form,.fvm-dialog .fv-body>.fv-stack{flex:none}
.fvm-dialog .fv-request{flex:none;gap:6px;border-color:var(--dsw-alias-brand-primary)}
.fvm-dialog .fv-request .fv-reason{white-space:pre-wrap;max-height:5em;overflow:auto;user-select:text}
.fvm-dialog .fv-sub,.fvm-dialog p,.fvm-dialog small{font-size:13px;margin:0;color:var(--dsw-alias-label-secondary)}
.fvm-dialog .fv-grid{display:grid;grid-template-columns:minmax(0,1fr) 96px;gap:12px;align-items:end}
.fvm-dialog .fv-grid.split{grid-template-columns:minmax(0,1fr) minmax(0,1fr)}
.fvm-dialog .fv-error{color:var(--dsw-alias-state-error-primary)}
.fvm-dialog .fv-warn{color:var(--dsw-alias-state-warn-primary)}
.fvm-dialog .fv-ok{color:var(--dsw-alias-state-success-primary)}
.fvm-dialog h3{margin:0;font-size:14px;font-weight:600}
.fvm-dialog .fv-choose{display:flex;flex-direction:column;gap:8px}
.fvm-dialog .fv-cards{display:flex;flex-direction:column;gap:8px;max-height:clamp(136px,35dvh,252px);overflow:auto;padding:3px;margin:-3px;scroll-padding:4px}
.fvm-dialog .fv-card{display:flex;flex:none;align-items:center;gap:12px;padding:12px;cursor:pointer;border-radius:12px;border:.5px solid var(--fv-edge);background:var(--fv-paper)}
@media(hover:hover){.fvm-dialog .fv-card:where(:hover:not(:has(:disabled))){background:var(--fv-soft)}}
.fvm-dialog .fv-card[data-selected=true]{background:var(--dsw-alias-button-ghost-active-fill,var(--fv-soft));border-color:var(--dsw-alias-button-ghost-active-border,var(--fv-muted))}
.fvm-dialog .fv-card-icon{display:grid;place-items:center;flex:none;width:36px;height:36px;border-radius:10px;background:var(--fv-soft);color:var(--fv-muted)}
.fvm-dialog .fv-card[data-selected=true] .fv-card-icon{background:var(--fv-paper);color:var(--fv-ink);border:1px solid var(--fv-edge)}
.fvm-dialog .fv-card-copy{flex:1;display:grid;gap:3px;grid-template-columns:minmax(0,1fr)}
.fvm-dialog .fv-card-copy strong{font-size:14px;font-weight:600;line-height:20px}
.fvm-dialog .fv-card-copy small{font:12px/18px ui-monospace,monospace;direction:ltr;text-align:left}
.fvm-dialog .fv-privacy{display:flex;align-items:flex-start;gap:9px;color:var(--fv-muted);padding:2px 0}
.fvm-dialog .fv-privacy svg{margin-top:2px}
.fvm-dialog .fv-privacy strong{display:block;font-size:13px;font-weight:600;color:var(--fv-ink);margin-bottom:3px}
.fvm-dialog .fv-privacy p{font-size:12px;line-height:1.6}
.fvm-dialog .fv-actions{display:flex;gap:8px;align-items:stretch;flex-wrap:wrap;padding-top:2px}
.fvm-dialog .fv-actions .fv-primary{flex:1 1 138px}
.fvm-dialog .fv-target{display:flex;align-items:center;gap:10px;flex-wrap:wrap}
.fvm-dialog .fv-target>div{flex:1 1 220px;display:grid;gap:3px}
.fvm-dialog .fv-target small{font-size:12px}
.fvm-dialog .fv-access{padding:16px;gap:12px;border-color:var(--fv-edge)}
.fvm-dialog .fv-access h3{display:flex;align-items:center;gap:7px}
.fvm-dialog .fv-access .fv-pill[data-enabled=true] svg{color:var(--dsw-alias-state-success-primary)}
.fvm-dialog .fv-access p{line-height:1.6}
.fvm-dialog .fv-access .fv-grant-help{color:var(--fv-ink);font-weight:500}
.fvm-dialog .fv-access .fv-actions .fv-primary{flex-basis:174px}
.fvm-dialog .fv-access .fv-actions button{flex-grow:1}
.fvm-dialog .fv-recovery{display:flex;align-items:center;gap:8px;flex-wrap:wrap}
.fvm-dialog .fv-recovery p{flex:1 1 220px}
.fvm-dialog .fv-advanced>summary{display:flex;align-items:center;gap:6px;min-height:24px;list-style:none;cursor:pointer;color:var(--fv-muted);font-size:13px;line-height:24px}
@media(pointer:coarse){.fvm-dialog .fv-advanced>summary{min-height:40px}}
@media(hover:hover){.fvm-dialog .fv-advanced>summary:hover{color:var(--fv-ink)}}
.fvm-dialog .fv-advanced>summary::-webkit-details-marker{display:none}
.fvm-dialog .fv-advanced>summary svg:last-child{margin-inline-start:auto;color:var(--fv-muted)}
.fvm-dialog .fv-advanced[open]>summary svg:last-child{transform:rotate(180deg)}
.fvm-dialog .fv-advanced[open]>summary{margin-bottom:12px}
.fvm-dialog .fv-advanced>section{border:none;padding:0;background:none}
.fvm-dialog .fv-service{display:grid;gap:6px;padding:12px 0;border-top:1px solid var(--fv-edge)}
.fvm-dialog .fv-service .fv-controls{gap:5px}
.fvm-dialog .fv-service small{font-size:12px}
.fvm-dialog .fv-service pre{margin:0;max-height:min(28dvh,240px);padding:10px;background:var(--dsw-alias-bg-base);border-radius:8px;overflow:auto;white-space:pre-wrap;user-select:text;font:12px/1.5 ui-monospace,monospace;direction:ltr;unicode-bidi:isolate}
.fvm-dialog .fv-paths{display:grid;gap:6px}
.fvm-dialog .fv-paths code{margin-bottom:3px}
.fvm-dialog code,.fvm-dialog textarea{font:13px/1.5 ui-monospace,monospace;display:block;white-space:pre-wrap;overflow-wrap:anywhere;user-select:text;direction:ltr;unicode-bidi:isolate}
.fvm-dialog code{background:var(--dsw-alias-bg-base);border-radius:8px;padding:9px}
.fvm-dialog textarea{resize:vertical;min-height:100px}
@media(max-width:480px){.fvm-dialog{width:calc(100vw - 28px);border-radius:20px}.fvm-dialog .fv-grid.split{grid-template-columns:1fr}.fvm-dialog .fv-head,.fvm-dialog .fv-body{padding:14px}.fvm-dialog section{padding:12px}.fvm-dialog .fv-head{gap:3px}}
@media(max-width:370px){.fvm-dialog .fv-grid{grid-template-columns:1fr}.fvm-dialog .fv-card-icon{display:none}.fvm-dialog .fv-actions .fv-primary{flex-basis:100%}.fvm-dialog .fv-actions button{flex-grow:1}}
`

    const icons = {
      vm: 'M3 5h18v12H3zM8 21h8M12 17v4M7 9l2 2-2 2m5 0h4',
      close: 'M6 6l12 12M6 18 18 6',
      refresh: 'M20 11a8 8 0 1 0-2 7M20 5v6h-6',
      server: 'M5 3h14a2 2 0 0 1 2 2v3a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2ZM5 14h14a2 2 0 0 1 2 2v3a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-3a2 2 0 0 1 2-2ZM7 6.5h.5M7 17.5h.5',
      shield: 'M12 2 4 5v6c0 5 3.4 9 8 11 4.6-2 8-6 8-11V5L12 2ZM8.5 11.8l2.4 2.4 4.8-5',
      plus: 'M5 12h14M12 5v14', edit: 'M4 16 16 4l4 4L8 20l-5 1 1-5ZM13 7l4 4',
      arrow: 'M4 12h16m-7-7 7 7-7 7', down: 'm6 9 6 6 6-6', check: 'M5 12l4 4L19 6',
      settings: 'M3 7h4m4 0h10M3 17h10m4 0h4M7 4h4v6H7zM13 14h4v6h-4z',
      trash: 'M3 6h18M9 6V3h6v3M6 6l1 15h10l1-15M10 10v7m4-7v7',
    }
    const icon = (name, size = 17) => h('svg', { width: size, height: size, viewBox: '0 0 24 24',
      fill: 'none', stroke: 'currentColor', strokeWidth: 1.8, strokeLinecap: 'round', strokeLinejoin: 'round',
      'aria-hidden': true, style: { flex: 'none' } }, h('path', { d: icons[name] }))
    const note = (text, cls) => h('p', { className: cls }, text)
    const code = value => h('code', null, value)
    const row = (...children) => h('div', { className: 'fv-row' }, ...children)
    const controls = (...children) => h('div', { className: 'fv-controls' }, ...children)
    const stack = (...children) => h('div', { className: 'fv-stack' }, ...children)
    const section = (...children) => h('section', null, ...children)
    const strong = value => h('strong', null, value)
    const button = (text, onClick, cls = '', disabled = false, props = {}) =>
      h('button', { type: 'button', onClick, disabled, className: `fvm-button ${cls || 'fv-outline'}`, ...props }, text)
    const fieldLabel = (label, control) => h('label', { className: 'fvm-field' }, label, control)
    const textField = (label, props) => fieldLabel(label, h('input', {
      className: 'fvm-input', autoComplete: 'off', spellCheck: false, autoCapitalize: 'none', ...props,
    }))
    const selectField = (label, value, disabled, change, choices) => fieldLabel(label,
      h('select', { className: 'fvm-config', value, disabled, onChange: e => change(e.target.value) },
        ...choices.map(([key, text]) => h('option', { key, value: key }, text))))
    const checkbox = (label, checked, set, disabled) => h('label', { className: 'fvm-checkbox' },
      h('span', null, h('input', { type: 'checkbox', checked, disabled, onChange: e => set(e.target.checked) }), icon('check', 12)), label)
    const disclosure = (name, title, badge) => h('summary', null, icon(name, 16), title,
      badge != null && h('span', { className: 'fv-pill' }, badge), icon('down', 16))
    const progress = label => h('progress', { className: 'fvm-progress', 'aria-label': label })
    function phaseOf(s, action, online) {
      if (!online) return 'unavailable'
      if (['connect', 'trust', 'generate', 'retry', 'check'].includes(action)) return 'verifying'
      if (s?.restricted || (s?.backend === 'linux' && (s.mode !== 'enabled' || !s.lastProbe || !s.mapping))) return 'blocked'
      if (s?.pending) return s.pending.phase === 'retry' && !s.busy ? 'checkFailed' : 'waiting'
      if (s?.probeFailed) return 'checkFailed'
      if (s?.lastProbe && s.profile?.remoteRoot && !s.mapping) return 'blocked'
      return s?.lastProbe ? 'verified' : s?.bound ? 'unverified' : 'idle'
    }
    const dot = phase => h('span', { className: 'fvm-dot', 'aria-hidden': true, 'data-phase': phase })
    const formOf = (profile, remember = true) => {
      const [, user, host, port] = /^([^@]+)@([^:]+):(\d+)$/.exec(profile?.address) || []
      const name = profile?.name === profile?.address ? '' : profile?.name || ''
      return { id: profile?.id || '', name, remember, user: user || '', host: host || '', port: port || '22',
        key: profile?.key || '', localRoot: profile?.localRoot || '', remoteRoot: profile?.remoteRoot || '' }
    }
    // Keep the user's opt-out when the pairing screen replaces the editor.
    const resumeDraft = (profile, previous) => formOf(profile, previous?.id === profile.id ? previous.remember : !!profile.id)
    const draftProfile = (draft, status) => {
      const address = `${draft.user.trim()}@${draft.host.trim()}:${Number(draft.port)}`
      return { id: draft.id, name: draft.name.trim() || address, address,
        key: draft.key.trim() || status.defaultKey, remoteRoot: draft.remoteRoot, localRoot: draft.remoteRoot ? status.workspace : '' }
    }

    function Confirm({ t, label, help, children, submit, cancel, busy, danger, submitLabel, blocked }) {
      return h('section', { role: 'group', 'aria-label': label }, strong(label), note(help), children,
        controls(button(t('dismiss'), cancel, '', busy, { autoFocus: true }),
          button(submitLabel || t('confirm'), submit, danger ? 'fv-outline fv-danger' : 'fv-primary', busy || blocked)))
    }

    const withIcon = (name, text) => h(React.Fragment, null, icon(name, 16), text)
    const primary = text => h(React.Fragment, null, text, icon('arrow', 16))
    const privacy = t => h('div', { className: 'fv-privacy' }, icon('shield', 16),
      h('div', null, strong(t('readScope')), note(t('readWarning'))))
    const differentWorkspace = (profile, workspace) => !!profile?.remoteRoot && !!profile.localRoot && profile.localRoot !== workspace

    // Selection is local only. Resolve by id against the latest overview, never
    // submit a stale draft or substitute a different VM after a refresh.
    function savedChoice(profiles, id, status) {
      const selected = profiles.find(p => p.id === id)
      const moved = differentWorkspace(selected, status.workspace)
      return { selected, moved, canConnect: !!selected && !moved && !status.profileError && !status.busy }
    }

    function Saved({ t, status, profiles, id, choose, act, busy }) {
      const { selected, moved, canConnect } = savedChoice(profiles, id, status)
      const current = useRef(null)
      useEffect(() => {
        const item = current.current, list = item?.parentElement
        if (!list) return
        const top = item.offsetTop - list.offsetTop
        if (top < list.scrollTop || top + item.offsetHeight > list.scrollTop + list.clientHeight) list.scrollTop = top - 3
      }, [id, profiles])
      return h('form', { onSubmit: e => e.preventDefault() },
        h('div', { className: 'fv-choose' },
          row(h('h3', null, t('profiles')), button(withIcon('plus', t('newProfile')), () => choose(null, id), 'fv-ghost', busy)),
          h('div', { className: 'fv-cards', role: 'radiogroup', 'aria-label': t('profiles') },
            ...profiles.map(p => h('label', { key: p.id, className: 'fv-card', 'data-selected': p.id === id,
              ref: p.id === id ? current : null },
              h('span', { className: 'fv-card-icon' }, icon('server', 20)),
              h('span', { className: 'fv-card-copy' },
                strong(p.name === p.address ? t('title') : p.name), h('small', null, p.address)),
              h('input', { className: 'fvm-radio', type: 'radio', name: 'fvm-profile', value: p.id, checked: p.id === id, disabled: busy,
                onChange: () => choose(p) }))))),
        !selected && note(t('chooseProfile'), 'fv-warn'), moved && note(t('reviewMapping'), 'fv-warn'),
        privacy(t),
        h('div', { className: 'fv-actions' },
          button(withIcon('edit', t('edit')), () => choose(selected, id), '', busy || !selected),
          button(primary(t('connect')), () => {
            if (canConnect) void act('connect', { profile: selected, save: false })
          }, 'fv-primary', busy || !canConnect, { title: selected?.address })))
    }

    function Form({ t, status, profiles, draft, cancel, update, act, error, busy }) {
      const [deleting, setDeleting] = useState(false)
      const [keys, setKeys] = useState(null)
      const old = profiles.find(p => p.id === draft.id)
      if (draft.id && !old) return status.profileError ? button(t('refresh'), () => act('overview'), '', busy)
        : stack(note(t('missingProfile'), 'fv-warn'), button(t(profiles.length ? 'profiles' : 'fresh'), cancel, 'fv-primary', busy))
      const moved = differentWorkspace(draft, status.workspace)
      const profile = draftProfile(draft, status)
      const dirty = !old || Object.keys(profile).some(k => old[k] !== profile[k])
      const save = draft.remember && dirty && !status.profileError
      const field = (key, label, hint, extra = {}) => textField(t(label), {
        value: draft[key], disabled: busy,
        placeholder: hint, onChange: e => update({ ...draft, [key]: e.target.value }), ...extra,
      })
      const submit = action => {
        if (!draft.user.trim() || !draft.host.trim() || !/^\d{1,5}$/.test(draft.port)) return error(t('addressNeeded'))
        if (!moved) void act(action, action === 'save' ? { profile } : { profile, save: !!save })
      }
      if (deleting && old) return h(Confirm, { t, label: t('delete'), help: t('deleteAsk'), busy, danger: true,
        submit: () => act('remove', { id: old.id }), cancel: () => setDeleting(false) }, code(old.name === old.address ? old.address : `${old.name} · ${old.address}`))
      return h('form', { onSubmit: e => { e.preventDefault(); submit('connect') } },
        row(h('h3', null, t(old ? 'editProfile' : 'fresh')),
          old && button(withIcon('trash', t('delete')), () => setDeleting(true), 'fv-ghost fv-danger', busy)),
        !draft.id && note(t('intro')),
        h('div', { className: 'fv-grid' },
          field('host', 'host', '172.16.105.2', { maxLength: 15, inputMode: 'decimal', required: true, dir: 'ltr' }),
          field('port', 'port', '22', { maxLength: 5, inputMode: 'numeric', required: true, dir: 'ltr' })),
        h('div', { className: 'fv-grid split' },
          field('user', 'user', t('userHint'), { maxLength: 32, required: true, dir: 'ltr' }),
          field('name', 'name', t('useAddress'), { maxLength: 80 })),
        h('details', { className: 'fv-advanced', key: draft.id, ...(moved ? { open: true } : {}) },
          disclosure('settings', t('options')),
          section(field('key', 'key', status.defaultKey, { maxLength: 96, dir: 'ltr' }), note(t('keyHelp')),
            keys === null ? button(t('chooseKey'), async () => {
              const response = await act('keys'); if (response?.keys) setKeys(response.keys)
            }, 'fv-ghost', busy) : keys.length ? selectField(t('chooseKey'), draft.key || status.defaultKey, busy,
              key => update({ ...draft, key }), [...new Set([status.defaultKey, ...keys, draft.key].filter(Boolean))].map(key =>
                [key, key === status.defaultKey ? `${t('keyDefault')} · ${key}` : key])) : note(t('noKeys')),
            strong(t('current')), code(status.workspace),
            field('remoteRoot', 'paths', t('pathsHint'), { maxLength: 4096, dir: 'ltr' }), note(t('mappingHelp')))),
        moved && section(note(t('otherPath'), 'fv-warn'), code(`${status.workspace} → ${draft.remoteRoot}`),
          button(t('useHere'), () => update({ ...draft, localRoot: status.workspace }), 'fv-primary', busy)),
        dirty && !status.profileError && checkbox(t('remember'), draft.remember, remember => update({ ...draft, remember }), busy),
        old && dirty && note(t('editAccess')),
        privacy(t),
        h('div', { className: 'fv-actions' },
          profiles.length > 0 && button(t('dismiss'), cancel, 'fv-ghost', busy),
          dirty && !status.profileError && button(t(draft.id ? 'update' : 'save'), () => submit('save'), '', busy || moved),
          button(primary(t(save ? 'connectSave' : 'connect')), undefined, 'fv-primary', busy || moved, { type: 'submit' })))
    }

    function Pair({ t, status, busy, act, notify, error, instructions }) {
      const { profile, phase, keyFingerprint, fingerprint } = status.pending
      const [checked, setChecked] = useState(false)
      const opened = status.native.open
      async function copy(text) {
        try { await navigator.clipboard.writeText(text); notify(t('copied')) }
        catch { error(t('copyFail')) }
      }
      const copyBtn = value => button(t('copy'), () => copy(value), 'fv-ghost', busy)
      const retry = () => button(t('retry'), () => act('retry'), phase === 'authorize' ? 'fv-outline' : 'fv-primary', busy || opened)
      const main = () => {
        if (phase === 'key') return section(strong(profile.key),
          profile.key === status.defaultKey ? stack(note(t('noKey')),
            button(t('create'), () => act('generate'), 'fv-primary', busy)) : note(t('missingKey'), 'fv-warn'))
        if (phase === 'trust') return section(strong(t('trustTitle')), note(t('trustHelp')),
          code(hostCheck), controls(copyBtn(hostCheck)), strong(t('hostKey')), code(fingerprint),
          checkbox(t('checked'), checked, setChecked, busy), note(t('trustScope')),
          button(t('trust'), () => act('trust', { fingerprint }), 'fv-primary', busy || !checked))
        if (phase === 'authorize') return section(strong(t('authTitle')),
          status.native.authorizing && !opened ? note(t(status.native.exitCode === 0 ? 'authDone' : 'authFailed'),
            status.native.exitCode === 0 ? 'fv-ok' : 'fv-warn') : note(t('authHelp')),
          note(t('password'), 'fv-warn'),
          opened ? row(strong(t(status.native.state === 'unknown' ? 'terminalUnknown' : 'terminalOpen')), button(t('closeTerminal'), () => act('close'), '', busy))
            : controls(button(t('authorize'), () => act('authorize'), 'fv-primary', busy), retry()),
          !opened && !instructions && button(t('manual'), () => act('instructions'), 'fv-ghost', busy),
          instructions && stack(note(t('consoleHelp')), h('textarea', { className: 'fvm-config', value: instructions, readOnly: true, 'aria-label': t('manual'),
            onFocus: event => event.currentTarget.select(), rows: 5 }), copyBtn(instructions)))
        return section(note(t('retryHelp')), retry())
      }
      return stack(row(strong(profile.address), h('small', null, t('pairing'))), main(),
        keyFingerprint && h('details', { className: 'fv-advanced' }, disclosure('shield', `${t('clientKey')} · ${profile.key}`), code(keyFingerprint)),
        button(t('back'), () => act('off'), '', busy))
    }

    // Authorizing the VM tools and selecting Linux as the Bash default are
    // separate actions. A stale explicit mapping blocks VM tools, but absence
    // of an inferred home folder only affects the optional Bash switch.
    function accessState(s) {
      const linux = s.backend === 'linux', enabled = s.mode === 'enabled'
      const stale = !s.mapping && (!!s.profile?.remoteRoot || linux)
      const ready = !!s.bound && !s.restricted && !!s.lastProbe && !stale
      const warning = !s.lastProbe ? (linux ? 'paused' : 'checkFirst')
        : stale ? 'noMap' : linux && !enabled ? 'resume' : ''
      return { linux, enabled, ready, warning, paused: linux && !!warning,
        canEnable: ready && s.mode === 'readonly' && !s.busy,
        canRoute: ready && enabled && !!s.mapping && !linux && !s.busy }
    }

    const serviceStates = {
      starting: 'serviceStarting', running: 'serviceRunning', stopping: 'serviceStopping', stopped: 'serviceStopped',
      exited: 'serviceExited', failed: 'serviceFailed', unknown: 'serviceUnknown',
    }
    // A stale folder mapping prevents launching a command, not inspecting or
    // stopping a process already running on the verified VM.
    function serviceAccess(s) {
      return !!s?.token && !!s.bound && !s.restricted && !!s.lastProbe && s.mode === 'enabled'
    }
    function canControl(state, op, ready = true) {
      if (op === 'stop') return state === 'starting' || state === 'running'
      if (op === 'restart') return ready && ['running', 'stopped', 'exited', 'failed'].includes(state)
      return op === 'logs'
    }

    // A restart reuses the id. Never attach an old log or confirmation to a
    // different run or to a different authorization snapshot.
    function serviceDetail(s, row, detail) {
      return detail && serviceAccess(s) && s.token === detail.token &&
        row.id === detail.id && row.startedAt === detail.startedAt ? detail : null
    }
    function serviceFailure(snapshot, token, payload, message) {
      const row = snapshot?.services?.find(item => item.id === payload.id)
      if (!row || !serviceDetail(snapshot, row, { token, id: payload.id, startedAt: payload.expectedStartedAt })) return null
      return { serviceError: message }
    }
    function serviceReply(intent, result) {
      if (!result) return null
      if (result.serviceError) return { ...intent, kind: 'error', text: result.serviceError }
      const item = result.service, row = result.services?.find(record => record.id === intent.id)
      if (!row || item?.id !== intent.id) return null
      if (intent.op === 'logs') {
        if (typeof item.text !== 'string') return null
        return serviceDetail(result, row, { ...intent, kind: 'logs', text: item.text, truncated: !!item.truncated })
      }
      if (intent.op !== 'restart' && intent.startedAt !== item.startedAt) return null
      return serviceDetail(result, row, { ...intent, startedAt: item.startedAt, kind: 'updated' })
    }

    function Services({ t, status: s, act, busy }) {
      const [selection, select] = useState(null)
      const disabled = busy || s.busy, ready = accessState(s).ready && !!s.lastProbe?.python3
      const intentFor = (item, op) => ({ token: s.token, id: item.id, startedAt: item.startedAt, op })
      async function run(item, op) {
        if (disabled || !canControl(item.state, op, ready)) return
        const intent = intentFor(item, op)
        select(intent)
        const result = await act('service', { op, id: item.id, expectedStartedAt: item.startedAt })
        select(current => current === intent ? serviceReply(intent, result) : current)
      }
      function entry(item) {
        const { id, name, state, startedAt, endedAt, exitCode } = item
        const detail = serviceDetail(s, item, selection)
        const logs = detail?.kind === 'logs', asking = detail?.kind === 'confirm' && canControl(state, detail.op, ready)
        const ask = op => select({ ...intentFor(item, op), kind: 'confirm' })
        const duplicate = s.services.some(other => other.id !== id && other.name === name)
        const title = duplicate ? `${name} · ${id.slice(0, 8)}` : name || id
        const stateLabel = t(Object.hasOwn(serviceStates, state) ? serviceStates[state] : 'serviceUnknown')
        const times = [`${t('serviceStart')} ${new Date(startedAt).toLocaleString()}`,
          endedAt && `${t('serviceEnd')} ${new Date(endedAt).toLocaleString()}`,
          Number.isInteger(exitCode) && `${t('serviceExit')} ${exitCode}`].filter(Boolean)
        return h('div', { key: id, role: 'group', 'aria-label': title, className: 'fv-service' },
          row(strong(h('bdi', null, title)), h('span', { role: 'status', className: 'fv-pill' }, stateLabel)),
          h('small', null, times.join(' · ')),
          item.message ? note(item.message, 'fv-warn') : state === 'unknown' && note(t('serviceUncertain'), 'fv-warn'),
          asking ? h(Confirm, { t, label: `${t(detail.op === 'stop' ? 'serviceStop' : 'serviceRestart')} · ${title}`,
            help: t(detail.op === 'stop' ? 'stopAsk' : 'restartAsk'), submitLabel: t(detail.op === 'stop' ? 'serviceStop' : 'serviceRestart'),
            busy, blocked: disabled, danger: true,
            cancel: () => select(null), submit: () => run(item, detail.op) })
            : controls(button(t(logs ? 'refreshLogs' : 'serviceLogs'), () => run(item, 'logs'), 'fv-ghost', disabled),
              logs && button(t('hideLogs'), () => select(null), 'fv-ghost'),
              canControl(state, 'stop') && button(t('serviceStop'), () => ask('stop'), 'fv-outline fv-danger', disabled),
              canControl(state, 'restart') && button(t('serviceRestart'), () => ask('restart'), '', disabled || !ready,
                { title: ready ? undefined : t(s.lastProbe?.python3 ? 'noMap' : 'noPython') })),
          detail?.kind === 'error' && h('p', { role: 'alert', className: 'fv-error' }, detail.text || t('failed')),
          detail?.kind === 'updated' && h('p', { role: 'status' }, t('serviceUpdated')),
          logs && detail.truncated && note(t('truncated')),
          logs && h('pre', { tabIndex: 0, 'aria-label': `${t('serviceLogs')} · ${title}` }, detail.text || t('noLogs')))
      }
      return h('details', { className: 'fv-advanced', onToggle: e => { if (!e.currentTarget.open) select(null) } },
        disclosure('server', t('services'), s.services.length),
        section(...s.services.map(entry)))
    }

    function Connected({ t, status: s, act, busy, dismiss }) {
      const [ask, setAsk] = useState('')
      const [advanced, setAdvanced] = useState(false)
      const grantHelpId = React.useId()
      const probe = s.lastProbe
      const { linux, enabled, ready, warning, paused, canEnable, canRoute } = accessState(s)
      const paths = s.mapping ? h('div', { className: 'fv-paths' },
        note(t('current')), code(s.mapping.localRoot), note(t('remoteFolder')), code(s.mapping.remoteRoot),
        note(t('mappingHelp')), note(t('scope'))) : null
      const labels = { linux: 'route', off: 'disconnect', readonly: 'restrict' }
      const help = { linux: 'routeAsk', off: 'revokeAsk', readonly: 'restrictAsk' }
      if (ask) {
        const blocked = ask === 'linux' && !canRoute
        return stack(strong(s.target), h(Confirm, { t, label: t(labels[ask]), help: t(help[ask]), busy, blocked,
          cancel: () => setAsk(''), submit: () => { if (!blocked && !busy) void act(ask) }, danger: ask === 'off' },
          blocked && warning && note(t(warning), 'fv-warn'),
          ask === 'linux' ? paths : null))
      }
      const resuming = warning === 'resume'
      const resumeId = `${grantHelpId}-resume`
      const grantDescription = resuming ? `${grantHelpId} ${resumeId}` : grantHelpId
      const restore = linux && button(t('restore'), () => act('local'), '', busy)
      return stack(
        h('div', { className: 'fv-target' }, h('div', null, strong(s.target),
          probe && h('small', { title: t('recent') }, `${probe.os} · ${probe.arch} · ${t('last')} ${new Date(probe.checkedAt).toLocaleString()}`)),
          button(t('retry'), () => act('check'), 'fv-ghost', busy || s.busy)),
        warning && h('div', { className: 'fv-recovery' },
          h('p', { className: 'fv-warn', id: resuming ? resumeId : undefined }, t(warning)), paused && restore),
        probe && !probe.python3 && note(t('noPython'), 'fv-warn'),
        h('section', { className: 'fv-access', 'aria-label': t('access') },
          row(h('h3', null, withIcon('shield', t('access'))),
            h('span', { role: 'status', className: 'fv-pill', 'data-enabled': enabled },
              enabled && icon('check', 15), t(enabled ? 'enabled' : 'readonly'))),
          resuming && paths,
          ready && (enabled ? note(t('grantedHelp')) : h('p', { id: grantHelpId, className: 'fv-grant-help' }, t('grantHelp'))),
          h('div', { className: 'fv-actions' },
            enabled ? button(t('restrict'), () => setAsk('readonly'), '', busy)
              : button(t('enable'), () => { if (canEnable && !busy) void act('enable') }, 'fv-primary fv-grant', busy || !canEnable,
                { 'aria-describedby': ready ? grantDescription : undefined }),
            enabled && ready && button(primary(t('chat')), dismiss, 'fv-primary', busy))),
        serviceAccess(s) && !!s.services?.length && h(Services, { t, status: s, act, busy }),
        h('details', { className: 'fv-advanced', open: advanced, onToggle: e => setAdvanced(e.currentTarget.open) },
          disclosure('settings', t('advanced'), linux ? t('linuxBash') : null),
          section(row(strong(t('backend')), h('span', { className: 'fv-pill' }, t(linux ? 'linux' : 'local'))),
            !warning && note(t(linux ? 'linuxHelp' : 'localHelp')),
            !resuming && paths, ready && !s.mapping && note(t('noMap'), 'fv-warn'),
            !warning && !!s.mapping && !enabled && !linux && note(t('needEnable')),
            linux ? !paused && restore : button(t('route'), () => setAsk('linux'), '', busy || !canRoute))),
        row(s.native.open ? controls(strong(t(s.native.state === 'unknown' ? 'terminalUnknown' : 'terminalOpen')),
          button(t('closeTerminal'), () => act('close'), '', busy))
          : button(withIcon('vm', t('terminal')), () => act('terminal'), 'fv-ghost', busy || !ready || s.busy, { title: t('openHelp') }),
          button(t('disconnect'), () => setAsk('off'), 'fv-ghost fv-danger', busy)),
        !s.native.authorizing && (s.native.state === 'failed' || (s.native.state === 'exited' && s.native.exitCode !== 0)) && note(t('terminalFailed'), 'fv-warn'))
    }

    function RequestBanner({ t, prompt, ended, status, dismiss, hide, cancelling, declineFailed }) {
      if (!prompt) {
        if (!ended) return null
        const ready = status && accessState(status).ready
        const read = ready && ended === 'read', granted = ready && ended === 'execute' && status.mode === 'enabled'
        return row(h('p', { role: 'status', className: read || granted ? 'fv-ok' : 'fv-sub' },
          t(read ? 'readReady' : granted ? 'executeReady' : ended === 'expired' ? 'waitExpired' : 'waitEnded')),
          !(ready && status.mode === 'enabled') && button(t('chat'), dismiss, read || ended === 'expired' ? 'fv-primary' : 'fv-ghost'))
      }
      const execute = prompt.mode === 'execute'
      return h('section', { className: 'fv-request', 'aria-live': 'polite' },
        row(strong(t(execute ? 'waitExecute' : 'waitRead')), button(t('decline'), dismiss, 'fv-outline fv-danger', cancelling)),
        prompt.reason && h('p', { className: 'fv-reason', tabIndex: 0 }, t('reason'), h('bdi', null, prompt.reason)),
        note(t(execute ? 'requestExecute' : 'requestRead')),
        h('small', null, `${t('waitUntil')} ${new Date(prompt.expiresAt).toLocaleTimeString()} · ${t('declineHelp')}`),
        declineFailed && row(h('p', { role: 'alert', className: 'fv-warn' }, t('declineFailed')),
          button(t('closeOnly'), hide, 'fv-ghost')))
    }

    function Dialog({ t, children, dismiss, refresh, busy, phase, notice, error, stamp, banner, prompt }) {
      const ref = useRef(null), body = useRef(null), heading = useRef(null)
      const panelTitle = t('panelTitle')
      const title = prompt ? `${panelTitle} · ${t(prompt.mode === 'execute' ? 'waitExecute' : 'waitRead')}` : panelTitle
      const closeLabel = t(prompt ? 'declineClose' : 'close')
      useEffect(() => {
        const dialog = ref.current
        dialog.showModal()
        return () => dialog.close()
      }, [])
      // Don't transfer an Enter key intended for chat to a decision button.
      useEffect(() => { if (prompt) heading.current.focus() }, [prompt?.id])
      useEffect(() => { body.current.scrollTop = 0 }, [stamp, error, notice, prompt?.id])
      return h('dialog', { ref, className: 'fvm-dialog', 'aria-label': title,
        onCancel: event => { event.preventDefault(); dismiss() }, onKeyDown: e => e.stopPropagation() },
        h('div', { className: 'fv-head' }, h('h2', { ref: heading, tabIndex: -1 }, icon('vm', 21), panelTitle),
          controls(h('span', { className: 'fv-pill' }, dot(phase), t(phase)),
            button(icon('refresh'), refresh, 'fv-icon', busy, { 'aria-label': t('refresh'), title: t('refresh') }),
            button(icon('close'), dismiss, 'fv-icon', false, { 'aria-label': closeLabel, title: closeLabel }))),
        busy && progress(t('working')),
        h('div', { className: 'fv-body', ref: body, 'aria-busy': busy },
          banner,
          error && h('div', { role: 'alert', className: 'fv-error' }, error),
          !error && notice && h('div', { role: 'status', className: 'fv-ok' }, notice), children))
    }

    // This cursor is independent of the manager's operation/token. A heartbeat
    // returns the same id; neither that nor a reconnect should reopen a dialog.
    function watchRequests(connection, sessionId, after, receive) {
      let stopped = false, timer, flight, backoff = 1000
      async function watch() {
        const began = Date.now()
        flight = new AbortController()
        timer = setTimeout(() => flight.abort(), 30000)
        let delay = 0
        try {
          const reply = await connection.rpc.call(channel, 'watch', { sessionId, after }, flight.signal)
          if (stopped) return
          flight.signal.throwIfAborted()
          const next = reply?.ok ? reply.value?.request : undefined
          if (next !== null && (!next || typeof next.id !== 'string' || !next.id ||
            !['read', 'execute'].includes(next.mode) || typeof next.reason !== 'string' || !Number.isSafeInteger(next.expiresAt))) {
            throw new Error('Invalid watch response')
          }
          const id = next?.id || ''
          if (after !== id) {
            after = id
            receive(next && next.expiresAt > Date.now() ? next : null)
          } else if (Date.now() - began < 1000) {
            // An inactive session or old Host must not produce a tight loop.
            throw new Error('Early heartbeat')
          }
          backoff = 1000
        } catch {
          delay = backoff
          backoff = Math.min(20000, backoff * 2)
        } finally {
          clearTimeout(timer)
          if (!stopped) timer = setTimeout(watch, delay)
        }
      }
      void watch()
      return () => { stopped = true; clearTimeout(timer); flight.abort() }
    }

    function createDock(ctx) {
      const connection = ctx.get('connection')
      const locale = ctx.locale, t = locale.bind(namespace)
      const commandListeners = new Set()
      // The native terminal may replace the dock while it asks for a password.
      // Remember only the id and deadline, never the reason or credentials.
      const handoffs = new Map()
      ctx.inject(['commandUi'], scope => {
        scope.on('command/executed', (id, name) => {
          if (name === 'fusionvm') for (const listener of commandListeners) listener(id)
        })
      })
      const onLocale = fn => locale.subscribe(fn), language = () => locale.getSnapshot()
      const onConnection = fn => connection.state.subscribe(fn), transport = () => connection.state.getSnapshot()
      function Manager({ sessionId, Portal, running, historyOpen, conversation }) {
        useSyncExternalStore(onLocale, language)
        const online = useSyncExternalStore(onConnection, transport) === 'connected'
        const [open, show] = useState(false), [status, setStatus] = useState(null)
        const [profiles, setProfiles] = useState([]), [draft, setDraft] = useState(null)
        const [editingFrom, setEditingFrom] = useState(null)
        const [action, setAction] = useState(''), [error, setError] = useState(''), [notice, notify] = useState('')
        const [instructions, setInstructions] = useState('')
        const request = useRef(null), draftRef = useRef(null), view = useRef(null)
        const [prompt, setPrompt] = useState(null), [ended, setEnded] = useState(''), [decision, setDecision] = useState('')
        const waiting = useRef(null), decline = useRef(null), trigger = useRef(null)
        const cancelling = decision === 'sending', busy = !!action || cancelling, phase = phaseOf(status, action, online)
        const update = data => { draftRef.current = data; setDraft(data); setError(''); notify('') }
        const choose = (profile, from = null) => { setEditingFrom(from); update(formOf(profile)) }
        const hide = () => {
          if (waiting.current) {
            const { id, expiresAt } = waiting.current
            for (const [key, entry] of handoffs) if (entry.expiresAt <= Date.now()) handoffs.delete(key)
            handoffs.set(sessionId, { id, expiresAt })
          }
          show(false); setInstructions(''); notify(''); setError(''); setEnded('')
        }

        function receive(next) {
          const previous = waiting.current
          if (previous?.id === next?.id) return
          const closing = !!decline.current
          decline.current?.abort(); decline.current = null; setDecision('')
          waiting.current = next; setPrompt(next); setEnded('')
          if (next && handoffs.get(sessionId)?.id === next.id) return
          handoffs.delete(sessionId)
          if (next) {
            show(true)
            if (request.current && !request.current.quiet) request.current.refreshFor = next.id
            else void act('overview')
          } else if (closing) hide()
          else {
            setEnded(previous.expiresAt <= Date.now() ? 'expired' : previous.mode)
            if (transport() === 'connected') void act('status', {}, true)
          }
        }

        async function dismiss() {
          if (prompt !== waiting.current || decline.current) return
          if (!prompt) return hide()
          const controller = new AbortController(), { id } = prompt
          decline.current = controller; setDecision('sending')
          const timeout = setTimeout(() => controller.abort(), 6000)
          try {
            const reply = await connection.rpc.call(channel, 'decline', { sessionId, id }, controller.signal)
            if (decline.current !== controller || waiting.current !== prompt) return
            if (!reply?.ok || typeof reply.value?.cancelled !== 'boolean') throw new Error('Decline failed')
            receive(null)
          } catch {
            if (decline.current === controller && waiting.current === prompt) {
              decline.current = null; setDecision('failed')
            }
          } finally { clearTimeout(timeout) }
        }

        async function act(name, payload = {}, quiet = false) {
          if (!online) { if (!quiet) setError(t('offline')); return }
          if (decline.current && !quiet) return
          if (request.current) {
            // An explicit click may replace a passive read, never a mutation.
            if (quiet || !request.current.quiet) return
            request.current.abort()
          }
          const controller = new AbortController(), promptId = waiting.current?.id, token = view.current?.token
          controller.quiet = quiet
          request.current = controller
          if (!quiet) { setAction(name); setError(''); notify('') }
          const call = (action, args = {}) => connection.rpc.call(channel, 'manage',
            { sessionId, action, token, ...args }, controller.signal)
          const accept = result => {
            if (controller.signal.aborted) return
            const { profiles: rows, saved, removed, instructions: command, keys: _keys, service: _service, ...next } = result
            view.current = next; setStatus(next)
            if (next.restricted) {
              setProfiles([]); setEditingFrom(null); draftRef.current = null; setDraft(null); setInstructions(''); return
            }
            if (rows) setProfiles(rows)
            if (saved) { choose(saved); notify(t('saved')) }
            else if (removed) { choose(rows?.[0]); notify(t('removed')) }
            else if (!quiet && (next.pending || next.profile)) {
              const profile = next.pending?.profile || next.profile
              setEditingFrom(next.pending ? profile.id : null)
              update(resumeDraft(profile, draftRef.current))
            } else if (!draftRef.current && rows && (!waiting.current || !rows.length)) choose(rows[0])
            if (command) setInstructions(command)
            else if (next.pending?.phase !== 'authorize') setInstructions('')
          }
          let requestError
          try {
            const result = await call(name, payload)
            if (controller.signal.aborted) return
            if (!result.ok) {
              requestError = result.error?.message || t('failed')
              throw new Error(requestError)
            }
            accept(result.value)
            if (['authorize', 'terminal'].includes(name) && result.value.native?.open &&
                (!waiting.current || waiting.current.id === promptId)) hide()
            return result.value
          } catch {
            if (controller.signal.aborted) return
            // The host can have saved trust or revoked execution before a probe fails.
            // Refresh state but never resend a mutating request.
            let snapshot
            if (name !== 'status' && name !== 'overview') {
              try {
                const fresh = await call('overview')
                if (fresh.ok) { snapshot = fresh.value; accept(snapshot) }
              } catch {}
            }
            if (name === 'service' && !controller.signal.aborted) {
              const scoped = serviceFailure(snapshot, token, payload, requestError || t('failed'))
              if (!scoped) setError(t('serviceChanged'))
              return scoped
            }
            if (!controller.signal.aborted && !quiet) setError(requestError || t('failed'))
          } finally {
            if (request.current === controller) {
              request.current = null; setAction('')
              if (controller.refreshFor && waiting.current?.id === controller.refreshFor) void act('overview', {}, true)
            }
          }
        }
        useEffect(() => () => {
          request.current?.abort(); request.current = null
          decline.current?.abort(); decline.current = null
        }, [])
        useEffect(() => {
          if (!online) {
            request.current?.abort(); request.current = null; setAction('')
            view.current = null; setStatus(null); setInstructions(''); return
          }
          if (historyOpen && open && !view.current) void act('overview')
          else if (historyOpen && !running) void act('status', {}, true)
        }, [online, historyOpen, running])
        useEffect(() => {
          if (!prompt) return
          const expiry = setTimeout(() => {
            if (waiting.current === prompt) receive(null)
          }, Math.max(0, prompt.expiresAt - Date.now()))
          return () => clearTimeout(expiry)
        }, [prompt])
        useEffect(() => {
          if (!online || !historyOpen || !conversation) return
          const dock = trigger.current, doc = dock.ownerDocument, win = doc.defaultView
          let stop, disposed = false, visible = !win.IntersectionObserver
          const foreground = () => !disposed && visible && dock.isConnected && doc.visibilityState === 'visible' && doc.hasFocus()
          function sync() {
            if (!foreground()) { stop?.(); stop = null; return }
            if (!stop) stop = watchRequests(connection, sessionId, waiting.current?.id || '', next => {
              if (foreground()) receive(next)
              else sync()
            })
          }
          const observer = win.IntersectionObserver && new win.IntersectionObserver(([entry]) => {
            visible = entry.isIntersecting; sync()
          })
          observer?.observe(dock)
          doc.addEventListener('visibilitychange', sync)
          win.addEventListener('focus', sync); win.addEventListener('blur', sync)
          sync()
          return () => {
            disposed = true; observer?.disconnect(); stop?.()
            doc.removeEventListener('visibilitychange', sync)
            win.removeEventListener('focus', sync); win.removeEventListener('blur', sync)
          }
        }, [sessionId, online, historyOpen, conversation])
        useEffect(() => {
          const onCommand = id => { if (id === sessionId) void act('status', {}, true) }
          const sync = () => { if (document.visibilityState === 'visible') void act('status', {}, true) }
          commandListeners.add(onCommand)
          window.addEventListener('focus', sync)
          document.addEventListener('visibilitychange', sync)
          return () => {
            commandListeners.delete(onCommand)
            window.removeEventListener('focus', sync)
            document.removeEventListener('visibilitychange', sync)
          }
        }, [online, sessionId])
        const refresh = () => act('overview')
        const label = [t('title'), prompt && t(prompt.mode === 'execute' ? 'waitExecute' : 'waitRead'),
          status?.bound && t(status.mode === 'enabled' ? 'enabled' : 'readonly'),
          status?.backend === 'linux' && t('linuxBash'), t(phase)].filter(Boolean).join(' · ')
        const common = { t, status, act, busy, error: setError, notify }
        function content() {
          if (!online) return note(t('offline'))
          if (!status) return busy ? note(t('loading')) : button(t('refresh'), refresh, 'fv-primary')
          if (status.restricted) return stack(note(status.restricted, 'fv-warn'),
            status.backend === 'linux' && button(t('restore'), () => act('local'), 'fv-primary', busy),
            button(t('refresh'), refresh, '', busy))
          if (status.pending) return h(Pair, { ...common, key: status.token, instructions })
          if (status.bound) return h(Connected, { ...common, dismiss, key: status.token })
          if (status.backend === 'linux') return stack(note(t('unbound'), 'fv-warn'), button(t('restore'), () => act('local'), 'fv-primary', busy))
          if (profiles.length && (!draft || draft.id) && editingFrom === null) {
            return h(Saved, { ...common, profiles, id: draft?.id || '', choose })
          }
          if (!draft && !status.profileError) return busy ? note(t('loading')) : button(t('refresh'), refresh, 'fv-primary')
          const cancel = () => choose(profiles.find(p => p.id === editingFrom) || profiles[0])
          return h(Form, { ...common, profiles, draft: draft || formOf(), update, cancel, key: draft?.id || '' })
        }
        return h(React.Fragment, null, h('style', null, styles),
          button(h(React.Fragment, null, icon('vm', 16), dot(phase)),
            () => { handoffs.delete(sessionId); setEnded(''); show(true); void refresh() }, 'fvm-trigger', false,
            { ref: trigger, title: label, 'aria-label': label, 'aria-haspopup': 'dialog', 'aria-expanded': open }),
          open && h(Portal, null, h(Dialog, { t, dismiss, refresh, busy, phase, notice, prompt, stamp: status?.token,
            banner: h(RequestBanner, { t, prompt, ended, status, dismiss, hide, cancelling, declineFailed: decision === 'failed' }),
            error: error || status?.profileError || (status?.busy ? t('active') : '') }, content())))
      }
      return function Dock({ sessionId, useDocumentPortal, useSession, usePanelInfo }) {
        const Portal = useDocumentPortal()
        const conversation = usePanelInfo(s => s.activePanelId === null)
        const running = useSession(s => s.running), historyOpen = useSession(s => s.openState === 'open')
        const subagent = useSession(s => s.subagent), removed = useSession(s => s.removed)
        return !sessionId || removed || subagent ? null : h(Manager, { key: sessionId, sessionId, Portal, running, historyOpen, conversation })
      }
    }

    const automationStyles = controlStyles + `
.fvm-policy{display:grid;grid-template-columns:minmax(0,1fr);gap:12px;padding:16px;border:.5px solid var(--dsw-alias-settings-card-stroke,var(--fv-edge));border-radius:16px;background:var(--dsw-alias-settings-card-fill,var(--dsw-alias-bg-layer-2))}
.fvm-policy .fv-row,.fvm-policy h3{display:flex;align-items:center;gap:8px;flex-wrap:wrap}
.fvm-policy h3{margin:0;font-size:15px;font-weight:600}
.fvm-policy .fv-pill[data-on=true]{color:var(--dsw-alias-state-success-primary)}
.fvm-policy p,.fvm-policy dl,.fvm-policy dd{margin:0}
.fvm-policy p,.fvm-policy dt{color:var(--dsw-alias-label-secondary);font-size:13px}
.fvm-policy .fv-access-note{color:var(--dsw-alias-label-primary)}
.fvm-policy [role=alert]{color:var(--dsw-alias-state-error-primary)}
.fvm-policy dl{display:grid;grid-template-columns:fit-content(40%) minmax(0,1fr);gap:5px 12px;padding:12px;border-radius:8px;background:var(--fv-soft)}
.fvm-policy dd{font-size:13px;user-select:text;white-space:pre-wrap}
`
    function createAutomation(ctx) {
      const connection = ctx.get('connection'), locale = ctx.locale, t = locale.bind(namespace)
      const onLocale = fn => locale.subscribe(fn), language = () => locale.getSnapshot()
      const onConnection = fn => connection.state.subscribe(fn), transport = () => connection.state.getSnapshot()

      // Only the owner-facing package page can write the policy. Never submit
      // the first profile implicitly or retry a write after losing its reply.
      function Policy() {
        const [saved, setSaved] = useState(null), [choice, choose] = useState('')
        const [activity, setActivity] = useState('loading'), [error, setError] = useState('')
        const flight = useRef(null), info = React.useId()
        const active = !!saved?.selected, busy = !!activity
        const profile = saved?.profiles.find(item => item.id === (saved.selected || choice))
        async function sync(change) {
          if (flight.current || (change !== undefined && !saved)) return
          const controller = new AbortController()
          flight.current = controller
          setActivity(change === undefined ? 'loading' : change ? 'autoCheck' : 'working')
          setError('')
          async function readOrWrite(payload) {
            let result
            try {
              const signal = AbortSignal.any([controller.signal, AbortSignal.timeout(60000)])
              result = await connection.rpc.call(channel, 'automation', payload, signal)
              signal.throwIfAborted()
            } catch {
              if (!controller.signal.aborted) setError(previous => previous || t(payload.revision === undefined ? 'failed' : 'autoUnknown'))
              return false
            }
            if (!result?.ok || !Array.isArray(result.value?.profiles) || typeof result.value.revision !== 'string' || typeof result.value.selected !== 'string') {
              setError(previous => previous || result?.error?.message || t(payload.revision === undefined ? 'failed' : 'autoUnknown'))
              return false
            }
            setSaved(result.value)
            choose('')
            return true
          }
          try {
            if (change !== undefined && await readOrWrite({ revision: saved.revision, profile: change })) return
            if (controller.signal.aborted) return
            setActivity('loading')
            if (!await readOrWrite({}) && !controller.signal.aborted) setSaved(null)
          } finally {
            if (flight.current === controller) { flight.current = null; setActivity('') }
          }
        }
        useEffect(() => {
          void sync()
          return () => { flight.current?.abort(); flight.current = null }
        }, [])
        const field = (label, text) => h(React.Fragment, null, h('dt', null, t(label)), h('dd', { dir: 'ltr' }, text))
        return h('section', { className: 'fvm-policy', 'aria-label': t('autoTitle'), 'aria-busy': busy },
          h('style', null, automationStyles),
          row(h('h3', null, withIcon('shield', t('autoTitle'))),
            (busy || saved) && h('span', { role: 'status', className: 'fv-pill', 'data-on': active && !saved?.suspended && !busy },
              busy ? t(activity) : t(saved.suspended ? 'autoPaused' : active ? 'autoOn' : 'autoOff'))),
          busy && progress(t(activity)),
          note(t('autoScope')),
          saved && (saved.profiles.length ? selectField(t('autoProfile'), saved.selected || choice, busy || active,
            id => { choose(id); setError('') }, [['', t('autoChoose')],
              ...saved.profiles.map(p => [p.id, p.name === p.address ? p.address : `${p.name} · ${p.address}`])])
            : note(t('autoEmpty'))),
          profile && h('dl', null, field('autoAccount', profile.address), field('key', profile.key),
            field('autoWorkspace', profile.localRoot || t('autoAll')), profile.remoteRoot && field('remoteFolder', profile.remoteRoot)),
          (profile || active) && h('div', { id: info }, note(t('autoAccess'), 'fv-access-note'), note(t('autoRevoke'))),
          error && h('p', { role: 'alert' }, error),
          row(active ? button(t('autoDisable'), () => sync(null), '', busy, { 'aria-describedby': info })
            : !!saved?.profiles.length && button(t('autoEnable'), () => { if (profile) void sync(profile) }, 'fv-primary fv-grant', busy || !profile,
              { 'aria-describedby': profile ? info : undefined }),
            button(t('refresh'), () => sync(), '', busy)))
      }
      return function Automation({ view }) {
        useSyncExternalStore(onLocale, language)
        const online = useSyncExternalStore(onConnection, transport) === 'connected'
        if (view !== 'page') return null
        return online ? h(Policy) : note(t('offline'))
      }
    }

    return {
      inject: ['slots', 'locale', 'connection'],
      apply(ctx) {
        ctx.effect(() => ctx.locale.register(namespace, { en, zh }), 'fusion-vm.locale')
        const Dock = createDock(ctx)
        ctx.slots.inject(slot, () => ctx.slots.register({ name: slot, id: 'fusion-vm', order: 5 }, Dock))
        const configSlot = 'plugins.bundle.config', Automation = createAutomation(ctx)
        ctx.slots.inject(configSlot, () => ctx.slots.register({ name: configSlot, key: '@lightcolors/dshm-plugin-fusion-vm' }, Automation))
      },
    }
  },
})
