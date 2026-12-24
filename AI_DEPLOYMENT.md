# 给接收方 AI：部署与验收作业书

目标：在**当前接收方电脑**部署本包，用接收方自己批准的代理配置。不要寻找或连接打包者机器。用户已授权本包的正常部署；只对凭据来源、企业 IT 策略、付费和真实不明确事项询问本人。请你执行命令，不要让不熟悉技术的用户手写代码。

先读 `README.md`、`docs/GUARD_CLI.md`、`docs/DIAGNOSTICS_CLI.md`、`docs/CLIENT_COMPATIBILITY.md`。输出区分“已测通过、已证失败、未知”，不得把 exit 0/分数/节点名称说成账号安全证明。

## 0. P0 与禁止事项

凡是可能改变代理、TUN、DNS、节点、批准基准或客户端代理策略的维护，**先保存工作，精确停止 Claude Desktop、它的联网子进程、Cowork 服务/VM及可重生后台，确认没有短时重生**。关窗口不够。正常 UAC/IT 授权，不绕过权限；不得杀共享 WSL、vmcompute 或无关 Claude Code/其他软件。

只读探查与离线文件工作不必打断客户端；不能把检查自动升级为维修。无法识别的 VM/权限异常先停止部署流程，查明证据；本包没有强制跳过开关。不要重登账号、清 Cookie、改时区、换号、重装试错，或边运行客户端边注入网络故障。不安装 HTTPS 根证书、不解密流量、不读聊天/账号数据库。

**本包只保证经过中继的 CONNECT 失败关闭。** 不能因为这句话而无条件禁用系统网络；也不能忽略 OAuth/VM/连接器的独立路线。

## 1. 解压与只读摸底

PowerShell 示例，`$Kit` 必须改为你实际看到的解压根。下列路径全属于接收方。

```powershell
$Kit = (Get-Location).Path  # 先切到已解压的 ClaudeEnvironmentKit 根目录
$Data = Join-Path $env:LOCALAPPDATA 'ClaudeEnvironmentKit\guard'
$Reports = Join-Path $env:LOCALAPPDATA 'ClaudeEnvironmentKit\diagnostics'
& "$Kit\deployment\Verify-Package.ps1" -Root $Kit
& "$Kit\bin\guard.exe" --help
& "$Kit\bin\diagnose.exe" --output-dir $Reports
```

策略禁止脚本时，先遵守企业规则；允许的个人环境可仅对此进程使用 `powershell.exe -NoProfile -ExecutionPolicy Bypass -File <脚本>`，不要永久改系统执行策略。EXE 可直接运行；自编 EXE 未有商业代码签名，先验包，不能关闭杀毒绕过警告。

确认 Windows x64、系统 PowerShell/curl、目录写权限、当前唯一 Mihomo 及其**实际 `-f/--config` 路径**、端口占用、Claude 安装身份/版本、机器管理策略。有多个核心不要猜哪个，也不要先启随包核心。离线诊断的 unknown 要保留。

## 2. 获得接收方代理，选一种核心

接收方应提供自己有权使用的 Mihomo YAML/显式节点资料；不代购、不附送代理。凭据只在本机私有文件或环境中使用，不回显进聊天/报告。

- 已有正常 Mihomo：复用唯一现有核心及其可持续生效配置；不要启动随包核心。GUI 重新生成 YAML/订阅更新会影响指纹，必须处理其原生覆写与持久化机制，不复制其他机器的 ASAR。
- 没有代理客户端：可用 `third_party\mihomo\mihomo.exe`，不用安装 Clash GUI。复制 `templates\mihomo.template.yaml` 到私有目录并填完。模板是 HTTP **示例**，实际叶对象应来自接收方合法配置，可用 http/socks5/ss/vmess/vless/trojan；不要拿示例字段硬套所有协议。

Mihomo 工作目录显式指定为接收方数据目录下的 `core`。控制器和专用 HTTP listener 均绑定回环，随机控制器口令；端口先查空闲。专用组必须是只含一个显式叶节点的 select，不是 URLTest/fallback/自动选择链。`MATCH,DIRECT` 只是模板的其他流量规则，不是保险丝的直连回退。

默认 `tun_required:true`：原模板没有替你启 TUN，必须明确配置并核实。新电脑通常需正常管理员权限；不要为了变绿把参数改成 false。只有本人明确接受“仅显式代理应用”的较小范围时才设置 false，并在验收写明。不要自动开虚拟化或重启。

## 3. 初始化与配置生成

以下 `init` 仅能用于新的空数据目录，已有目录先读状态，不删库重来：

```powershell
& "$Kit\bin\guard.exe" --data-dir $Data init
```

编辑 `$Data\guard.json`，依据现场填写：
- `config_path`：实际核心 `-f` 指向的绝对 YAML 路径。
- `controller_url`：字面 `http://127.0.0.1:端口`，不是公网或域名地址。
- `listener`：`name/type/listen/port/proxy` 五个字段保持模板结构；`proxy` 等于单独的 `group`。`group`、`leaf`、`relay_port`、`doh_url`、`protected_domains` 与实际配置完全一致。
- `tun_required`、检测间隔/租约等按契约；首次保持 `expected_ip:""`、`expected_dns_ips:[]`，不要填打包者数据。
- `controller_secret_env` 默认 `GUARD_CONTROLLER_SECRET`；口令不写入 guard.json。可在当前进程设置这个环境变量，或仅在私有 `$Data\controller-secret.txt` 保存纯口令供常驻启动器读取。使用本人目录权限保护，不上传这个文件。

现有 YAML 可用离线生成器加入专用 listener、单节点组和定向 DoH；**仅生成新文件，不激活**：

```powershell
# 所有名称和端口都是示例，必须与 guard.json 对齐；完整域名列表以实际需要为准。
& "$Kit\bin\guard.exe" --data-dir $Data prepare-mihomo `
  --source-yaml '接收方现有配置绝对路径' --output-yaml '新候选配置绝对路径' `
  --leaf-name '接收方节点名称' --group-name 'ClaudePinned' `
  --listener-name 'ClaudePinnedIn' --listener-port 18194 `
  --doh-url 'https://接收方选定解析服务/dns-query' `
  --protected-domain claude.ai --protected-domain claude.com `
  --protected-domain anthropic.com --protected-domain accounts.google.com `
  --protected-domain challenges.cloudflare.com --protected-domain hcaptcha.com
```

额外认证、遥测和连接器域名应根据本人实际场景增补；不要宣称这份示例域名表穷尽所有未来请求。DoH 必须是可实际回答 DNS wire-format 请求的 HTTPS 服务；`nameserver-policy` 与批准组一致。

任何激活/重载前先完成第 0 节 P0。用**所选同版本核心**先只校验：

```powershell
$CoreHome = Join-Path $Data 'core'
New-Item -ItemType Directory -Force -Path $CoreHome | Out-Null
& "$Kit\third_party\mihomo\mihomo.exe" -t -d $CoreHome -f '实际候选YAML绝对路径'
```

已有核心用其原路径和已授权管理方式激活，备份原文件并回读；新机器且确认无别的核心时才启动随包核心：

```powershell
# 独立窗口前台运行；保持唯一核心；不在 Claude 运行时试换出口。
& "$Kit\third_party\mihomo\mihomo.exe" -d $CoreHome -f '实际生效YAML绝对路径'
```

本套件不会替你启动、重载、停止核心。切勿仅写候选文件就把 config_path 指向它，却仍让核心运行旧文件。

## 4. 首次绑定：测量不等于批准

为 `stage/approve/check` 加载控制器口令到当前 PowerShell 进程（文件仅接收方私有）：

```powershell
$env:GUARD_CONTROLLER_SECRET = [IO.File]::ReadAllText((Join-Path $Data 'controller-secret.txt')).Trim()
& "$Kit\bin\guard.exe" --data-dir $Data validate
& "$Kit\bin\guard.exe" --data-dir $Data target-status
& "$Kit\bin\guard.exe" --data-dir $Data stage
```

`validate` 是静态声明核验，`stage` 才做实链和新鲜 DNS。stage 成功后读取 `$Data\candidate.json`，向本人展示脱敏的配置摘要、当前出口IP、解析器IP及变更差异。IP 地区/可信度不能只由节点名字推断；出口IP与DNS IP不必相等。公共挑战服务是外部依赖，失败不改基准。

确认目标真正静默，候选符合本人意图后，使用**本次**输出的完整 `approve_fingerprint`：

```powershell
& "$Kit\bin\guard.exe" --data-dir $Data approve `
  --candidate (Join-Path $Data 'candidate.json') --approve-fingerprint '本次实际64位十六进制指纹'
& "$Kit\bin\guard.exe" --data-dir $Data check
```

approve 会再测并原子保存；不能手写 approved.json。全配置指纹包含非目标规则的变化，低频变更时重新走完整流程，而非自动学习。

## 5. 安装客户端路由策略，再启动守护

**顺序：目标静默 → 守护未运行 → approve/check → install-policy → run/status → 才启动客户端。** 常驻 run 占有排他锁；不要运行着它再执行安装或批准事务。

```powershell
& "$Kit\bin\guard.exe" --data-dir $Data install-policy
# 新窗口运行；它可从私有 controller-secret.txt 加载口令，不会打印口令。
& "$Kit\deployment\Run-Guard.ps1" -DataDir $Data
# 另一终端：
& "$Kit\bin\guard.exe" --data-dir $Data status
```

安装只管理 HKCU 的 `egressProxyUrl`，有原值备份和条件恢复。**任何非空/不可读 HKLM Claude 策略层、PAC 冲突均拒绝，交 IT，不删除机器策略。** 并不因为有普通管理键就自行放宽。

没安装 Claude 时可先完成策略与保险丝，再下载/安装，避免第一次启动前没有保护。下载助手默认仅计划：

```powershell
& "$Kit\deployment\Get-ClaudeInstaller.ps1"
& "$Kit\deployment\Get-ClaudeInstaller.ps1" -Fetch
# 如已获安装包：-VerifyOnly -PackagePath '实际MSIX路径'
```

只有 `verified`、产品 Claude、x64、Anthropic 有效签名才考虑安装。根据官方部署文档和正常 Windows App Installer/UAC 执行；本人接受条款、登录。缺微软框架依赖时只从官方补齐，不假装是全离线安装。latest 版本可能已变，重新读兼容说明并核验路由；不为匹配旧指纹降级/禁更新。本包故意不内置商用安装器。

## 6. 真实使用前的目标机验收

保存以下最小证据，敏感字段脱敏：
1. 唯一核心 PID、可执行路径与 -f 配置对应；controller/listener 同属该 PID；配置校验成功。
2. 本次批准指纹、实链/出口/DNS与基准一致、TUN满足要求；`check.gate_ok=true`。
3. 常驻 `status` 为新鲜 open，租约持续续期；不能只看进程存在。
4. 启动 Claude 后仅被动核其真实 PID/源端口确实连接 relay，再核 relay→专用 listener 的路径。匿名 curl 成功不能代替客户端证据。
5. OAuth 浏览器、Cowork guest、连接器、UDP/IPv6逐项记录实测或 UNKNOWN；未测不得说全客户端无旁路。
6. 主动漂移、断流、租约实验先再次 P0 停目标。测试只用匿名流量，确认失败切断旧隧道、恢复后也只在原批准基准恢复才开门。不得用真实登录会话作为故障试验流量。
7. 断网/合盖/换网恢复也要核新鲜状态和目标路径；未测试就写未测试。

完整在线诊断是额外检查，不会替代保险丝判定，也不会自动修：

```powershell
& "$Kit\bin\diagnose.exe" --online --output-dir $Reports
# 可显式 --controller http://127.0.0.1:实际端口 --controller-secret-env GUARD_CONTROLLER_SECRET
# --mixed-port 用接收方真实的通用 mixed 端口，不假定是保险丝端口。
```

没有通用 mixed 监听、没有受控 Edge CDP 等就保持 unknown，别为凑满分额外打开调试端口或系统代理。

## 7. 常驻、开机启动和换配置

默认 `Run-Guard.cmd` 是前台常驻，保留窗口；退出/崩溃时该中继不可用，不会自动直连。核心也要保持运行。请先完成现场验收，再按本人意愿在**当前用户** Startup 放指向 `Run-Guard.cmd` 的快捷方式；不要装全系统服务/守护进程或覆盖已有计划任务。若密钥仅存在当前环境，重新登录后会丢失；使用上面的私有口令文件，启动器仅给子进程传入，不写系统环境。核心的自启用其正常机制，不能新增第二核心。

换节点/DoH/端口/配置：P0停客户端 → `stop` → 等旧守护真正退出 → 备份当前私有配置 → 修改并验证/激活唯一核心 → stage → 展示差异批准 → approve/check → 必要时条件卸载旧策略再安装新策略 → run → 被动验收。普通巡检绝不自动重写批准基准。

```powershell
& "$Kit\bin\guard.exe" --data-dir $Data stop
```

返回 stop_requested 只是请求，不是已停；确认精确 PID 已退出、旧监听已关闭。残留 `.guard.lock` 先核 PID/创建时间/监听/事故原因，不能盲删，也不要扩大杀进程范围。

## 8. 回滚和故障恢复

仍须先 P0，停止本守护并读回，再执行：

```powershell
& "$Kit\bin\guard.exe" --data-dir $Data uninstall-policy
```

它只在注册表现值仍等于本工具拥有的值时恢复备份。值已被别人改动时拒绝，不能强制覆盖。若原来不存在仅删除该值，不清整个 Claude 键。保留策略备份直到验收完毕。

核心配置恢复仅用本次操作前自己的备份，并在 P0 下用原核心校验与恢复；已有他人变更先比较，别全盘回滚。删除快捷方式时确认它指向本包。没有恢复路由证明前不要重新启动 Claude；不要临时取消代理让它直连“看看好没好”。

## 9. 交付本机结果

给本人：版本/批准配置摘要、入口路径、开机方式、当前状态、实际证据、尚未验证的范围、停用与回滚路径。不要回传凭据、原始完整配置或聊天资料。不能只复述本包作者的离线测试结果，必须区分当前机器真正完成了哪几项。
