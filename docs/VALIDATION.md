# 发布验收与已知边界

本文件区分**工具包自身已执行的验证**和**接收方电脑仍需完成的联调**。不是账号风险评分，不承诺任何封禁概率，也不将测试夹具说成真实网络结果。

## 已执行的构建/离线验证

| 层级 | 实际结果 | 包内证据 |
|---|---|---|
| 保险丝全量源码测试 | **162 tests / OK**；父级独立重跑，不只引用子任务自报 | `evidence/guard-tests.txt` |
| 诊断源码测试 | **61 tests / OK**；包括默认离线不联系控制面/外网及未知不能变绿 | `evidence/diagnostics-tests.txt` |
| 部署与校验助手 | **7 tests / OK**；覆盖下载默认只计划、缺文件拒绝、manifest 篡改/越界、启动器私有环境传递和退出码 | `evidence/deployment-tests.txt` |
| 实际冻结 EXE | **22 个预期结果全部满足**；两套不同节点类型/组/端口/DoH 合成配置，使用新用户目录、空开发工具 PATH、中文数据目录 | `evidence/frozen-acceptance.json` |
| 冻结诊断输出 | 19 检查；offline=true；decision=incomplete；latest.json 与 stdout 一致 | 同上；这不是网络已通过 |
| 冻结依赖清单 | 真实读取 one-file 内嵌目录，核 psutil、PyYAML、websocket 及项目模块；PE 为 x64 | `evidence/frozen-inventory.json` |
| Windows 静默修复 | 84 个定向测试；独立小型复审；父级核源文件指纹及注册表事务后半段逐字节未变 | `evidence/windows-review-scope.json` |
| Python 语法/隐私/完整性 | 文件数、源码语法数、嵌套源码扫描、私人标记结果由发布脚本计算，不手填 | `evidence/package-audit.json`、`manifest.json` |

原始测试输出只替换了构建者本地路径前缀以保护隐私，测试名称、断言结果、用时与计数保留；其中预期拒绝、argparse 错误、fake token 和示例 IP 是合成负例，不是生产报错或可用代理。

## 具体验证了哪些行为

- 默认无隐式动作、未批准拒绝运行、不能覆盖脏数据目录。
- 两套独立参数生成新的 Mihomo 候选文件、保留输入原文件；静态配置校验有效且不回显凭据。
- 配置/凭据/规则/DoH/模式漂移、控制面或 DNS/TLS 证据未知时拒绝；不自动学习。
- 真实随机回环 socket 验证：初始关闭、上游失败不直连、租约到期切断旧连接、慢头部期限及 handler 数量有界。
- HKLM **整层**遮盖、PAC 冲突、活动目标/未知 VM 拒绝；原值备份与“只有现值仍属于本工具才回滚”的事务分支。
- 完整服务清单证明 HCS 平台未安装/已停止时可 N/A；运行时必须有效未过滤清单。只按微软公开源码确认的精确 WSL Owner/type 排除正常共享 WSL；其他 VM 仍未知。
- SystemRoot 下精确系统 curl，不靠开发工具 PATH；中文路径下 UTF-8 JSON 输出。
- 启动器测试使用当场编译的**无网络合成子程序**，验证实际 argv、进程内口令读取和退出码；没有用真 Claude 或修改注册表。

重新验证命令和工具本身随包：`build/run_tests.py`（需要开发环境）与 `build/verify_frozen_release.py`（测试 EXE，无真实代理配置）。普通运行者无需测试用 Python。

## 隔离与实际部署边界

本次通用版开发/构建/测试没有调用构建者的生产代理控制 API，没有改动其 Claude、注册表代理策略、TUN、核心或批准基准；没有安装/启动下载的官方 Claude 客户端。网络仅用于公开依赖与资料取得，单元/冻结验收使用隔离夹具、回环及离线入口。

**空 PATH＋空用户目录≠全新 Windows 虚拟机。** 真实 Windows 10 新装机、目标机权限差异、TUN驱动/虚拟化、管理员策略和杀毒兼容性，未在另一台机器上验证。冻结启动通过也不证明接收方已部署成功。

**当前冻结测试没有真实批准一个可联网代理，没有写真实 HKCU，也没有实际开启 Cowork。** 保险丝打开与断隧道分支由源码隔离 socket/控制面夹具验证；接收方须按 AI_DEPLOYMENT.md 用自己的代理完成真实绑定、应用路由和回滚验收。

## 不可扩大的结论

1. 官方 Claude Desktop **4.23118.0.0** 仅做下载验签与静态调用链审计；有代理读取与 guestProxy 传递，不等于已运行并确认同出口。详见 `docs/CLIENT_COMPATIBILITY.md`。
2. Mihomo 1.19.32 `/configs` 的 General 不含 DNS。缺失字段在观察结果明确标记，仍核磁盘完整指纹、专用实链、新鲜 DoH；不是实时逐字段 DNS 核验，也不是全机逐包无泄漏证明。
3. HCS Owner 是客户端提供的元数据，不是抗伪冒身份认证；静默是重复的时点检查，不是防止其他进程重启目标的原子屏障。公开依据见 `source/guard/repair-evidence/sources.md`。
4. 仅保护确实经过该 CONNECT 中继的 TCP 隧道。外部 OAuth 浏览器、Cowork guest、MCP/连接器、UDP/IPv6、睡眠/换网全场景，需现场分别核验；未测均 UNKNOWN。
5. 检查有周期，租约不是硬实时零窗口。公共挑战服务中断、DNS解析器IP轮换或权限缺失可能保守关闸，不能自动放宽或自动改基准。
6. 本包未签名；manifest 校验是完整性，不是发布者身份认证。第三方版权文件及许可证必须保留，Mihomo 对应源码已随包。

最终分发包按 manifest 对每个成员校验，并在新的解压路径重跑冻结入口及整套源码测试；不得用“压缩成功”替代这一关。最终文件以交付消息提供的 ZIP 为准，不是开发目录中的中间产物。
