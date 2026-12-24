# Claude Desktop 版本适配与验收边界

## 本次核验对象

- 官方部署文档：[Deploy Claude Desktop for Windows](https://support.claude.com/en/articles/12622703-deploy-claude-desktop-for-windows)
- 官方获取入口：`https://claude.ai/api/desktop/win32/x64/msix/latest/redirect`
- 实际取得：Claude Desktop x64，MSIX **4.23118.0.0**，296041897 字节。
- Authenticode：**Valid**，签发者 **Anthropic, PBC**。
- MSIX SHA256：`0432bd1247d4ee241432553d581a89931ea77ffb2abf05165cce23684b610165`
- `app/resources/app.asar` SHA256：`a22afd690cc3a9497f40228e17c02c4a83859615627a7b429de3122a8b72ec58`
- 核验方式：下载与验签脚本实跑；归档只读静态分析及独立复跑；**未安装、未运行这个客户端版本**。

这些指纹仅说明本次审过哪个版本，不是接收方必须永久使用该版本。官方 latest 以后可能变化：新版本需重新核对代理策略和真实运行路线，不能把“官网最新”当作“已经过本套件运行验收”。不建议为匹配旧指纹擅自降级或关闭安全更新。

## 已确认的静态行为

### 固定代理入口仍存在

`egressProxyUrl` 配置经过管理策略读取与解析，进入 Electron 的 `proxy-server` 启动开关。schema 支持 HTTP，因此配置可以是 `http://127.0.0.1:<保险丝端口>`。这是有调用链支持的静态结论，不是仅搜索到字符串。

来源：ASAR `.vite/build/index.pre.js`，成员内字节偏移 1034274、1039457、1045754、1054377、1106714；`.vite/build/index.chunk-CUXoxsyW.js`，偏移 823360、1492857。

### HKLM 会遮盖 HKCU 整层

注册表策略位置通常为 `SOFTWARE\Policies\Claude`。该版本发现 HKLM 层存在条目后会选择 **HKLM 整层**，并非只覆盖同名设置。企业电脑即使 HKCU 的 `egressProxyUrl` 写成功，也可能完全不被采用。

部署时必须先检查机器层管理策略。存在冲突或无法读取时停止并交由接收方/IT处理，不自动删除企业策略，也不以写入成功宣布已接管代理。

来源：`index.pre.js`，偏移 1034274–1035800，包含 `enumRegistryValues("HKLM",t)` 和 `return ... o("HKLM",r)` 分支。

### Cowork 有参数传递，但执行未知

固定代理分支生成 `HTTP_PROXY`、`HTTPS_PROXY`、`NO_PROXY`；VM 启动路径再传入 `guestProxy`。这只证明参数传到 Windows VM 服务入口，不证明 VM 内所有流量遵守该代理。本包不自动开启 Cowork、Windows 虚拟化功能或重启系统。

来源：`index.chunk-CUXoxsyW.js`，偏移 4655235、4702418、4704450、3358175。

## 不能据此宣称的能力

**原生客户端代理配置本身不是失败封闭保证。** 该版本存在如下日志原文：

> `sending this request with the session's current proxy settings, so it may not go through the pinned proxy`

来源：`index.chunk-CUXoxsyW.js`，偏移 1495003。它说明无法确认 pinned proxy 生效时有继续使用当前 session 配置的路径；不能以注册表值存在替代真实路由检查。

PAC 获取失败还存在：

> `guest connects directly`

来源：同成员，偏移 4655926 附近。本包使用固定 HTTP 入口，不配置 PAC；发现 PAC/其他管理策略冲突时不能放行部署。

外部浏览器通过 `shell.openExternal` 另行打开。它不会因为桌面应用设了专用代理就自动具备同样保护；完整 OAuth/SSO 是否走外部浏览器、浏览器是否使用批准出口，都要现场单独核验。

## 接收方最终验收

1. 先验证保险丝自身初始关闭、异常关闭、旧连接断开和租约到期关闭。
2. 在明确停止 Claude/Cowork 后安装固定代理策略并核机器层优先级；首次启动前确认配置冲突为零。
3. 启动客户端后，只作被动 PID/源端口关联，确认实际连接进入保险丝，而不是仅看匿名探针或节点显示名。
4. 外部浏览器、Cowork VM、独立连接器和 UDP/IPv6 未核验时分别记为 **UNKNOWN**，不要报告“整个 Claude 完全不会直连”。
5. 主动断流或换出口测试前必须再次停止目标应用；不得边登录边试错。

保险丝的网络级失败关闭只约束**确实经过它的 CONNECT 连接**。本包不冒充操作系统全出口防火墙，也不承诺账号状态或封禁概率。
