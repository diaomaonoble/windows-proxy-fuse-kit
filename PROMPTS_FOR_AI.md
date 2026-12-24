# 给 AI 的精准接手提示词（PROMPTS_FOR_AI）

<!-- DIRECT_DOWNLOAD_START -->
## 📦 官方免 Git 直链下载（国内朋友可直接下载压缩包，带防篡改 SHA-256 校验）

- **Release 发布页（最新 v1.1.0 · 含全新 3D 石英玻璃管面板）**：https://github.com/diaomaonoble/windows-proxy-fuse-kit/releases/tag/v1.1.0
- **压缩包直链（4808 KB）**：https://github.com/diaomaonoble/windows-proxy-fuse-kit/releases/download/v1.1.0/Windows-Proxy-Fuse-Kit-v1.1.0.zip
- **校验文件直链**：https://github.com/diaomaonoble/windows-proxy-fuse-kit/releases/download/v1.1.0/CHECKSUMS.sha256
- **整包 SHA-256**：`554CE62C7D25A1B0E8B59900BA22C56F6A27F614F3C0D33E2A6A58D883EACEC4`

> **免折腾提示**：不需要会用 `git`！直接点上方压缩包直链下载（若网络访问 GitHub 较慢，可开代理或用常用下载器拉取），**落盘后先核对 SHA-256 严格等于 `554CE62C7D25A1B0E8B59900BA22C56F6A27F614F3C0D33E2A6A58D883EACEC4`** 再解压；然后把整个解压目录交给你的本机 AI（Claude Code / Antigravity / Cursor / Codex / Hermes / Trae）并复制下方提示词即可全自动跑通！
<!-- DIRECT_DOWNLOAD_END -->


> 适用对象：Claude Code、Antigravity、Hermes、Cursor、Codex 等本机 AI Agent（Windows x64）。

---

## 场景一：零改动只读环境体检 + 跑全栈单元测试

```text
请帮我克隆并验证开源全栈保险丝套件 windows-proxy-fuse-kit：
- 仓库地址：https://github.com/diaomaonoble/windows-proxy-fuse-kit

请按以下只读边界执行（严禁改我系统代理、注册表或杀现有代理进程）：
1. 克隆仓库并安装 `psutil`、`pyyaml`、`Pillow`。
2. 跑诊断模块 61 项单测与监控面板单测（`diagnostics/tests` 与 `monitor/test_*.py`）。
3. 运行离线只读体检：`python diagnostics/src/diagnose.py`。
4. 用通俗白话给我汇报当前网络与代理环境体检结果。
```

---

## 场景二：为 Claude / Antigravity / 任意桌面端部署单路故障封闭保险丝

```text
请参照 `windows-proxy-fuse-kit` 中的 `AI_DEPLOYMENT.md`、`guard/CLI_CONTRACT.md` 和 `guard/route.example.json`，为我部署一套故障封闭（Fail-Closed）代理保险丝：

【严守红线】
1. 绝不把我的真实代理配置、节点口令或订阅链接写进任何 git 仓库或公共日志。
2. 绝不自动放宽 IP/DNS 基准、绝不自动重学基准、绝不自动切节点、绝不回退 DIRECT。
3. 涉及我本人提供节点配置、确认出口 IP / DNS 基准、或停机维护目标软件时，必须暂停由我本人确认。
```

---

## 场景三：启用全端液态玻璃只读监控面板 + 365 天环境变动日志

```text
请参照 `windows-proxy-fuse-kit/monitor/instances.example.json`，帮我配置并启动多路只读监控面板（Liquid-Glass Monitor UI）与环境变动日志（`envjournal.py`）：
1. 按我本地各个保险丝的状态口（仅 `127.0.0.1` 回环只读）生成我的私有 `instances.json`（放进 `.gitignore` 忽略目录，绝不提交）。
2. 启动只读监控采集与桌面面板，确认绿/黄/红三色状态、心跳年龄和 365 天 `envjournal` 变动日志正常记录，且面板不触碰任何账号 Cookie 或修改代理配置。
```

---

> ⭐ **跑通后觉得好用？** 欢迎顺手给仓库 [diaomaonoble/windows-proxy-fuse-kit](https://github.com/diaomaonoble/windows-proxy-fuse-kit) 点个右上角 **Star** 收藏防走丢，后续升级保险丝规则与面板也方便第一时间跟进！
