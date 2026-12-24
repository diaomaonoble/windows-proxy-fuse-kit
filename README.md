# Windows Proxy Fuse Kit (Full-Stack Fail-Closed Fuse + Liquid-Glass Multi-Instance Monitor)

![Windows Proxy Fuse Kit — Fail-Closed Backend Fuse + 4K Liquid-Glass Multi-Instance Monitor](./docs/preview_hero.png)

<!-- DIRECT_DOWNLOAD_START -->
## 📦 官方免 Git 直链下载（国内朋友可直接下载压缩包，带防篡改 SHA-256 校验）

- **Release 发布页（最新 v1.1.0 · 含全新 3D 石英玻璃管面板）**：https://github.com/diaomaonoble/windows-proxy-fuse-kit/releases/tag/v1.1.0
- **压缩包直链（4808 KB）**：https://github.com/diaomaonoble/windows-proxy-fuse-kit/releases/download/v1.1.0/Windows-Proxy-Fuse-Kit-v1.1.0.zip
- **校验文件直链**：https://github.com/diaomaonoble/windows-proxy-fuse-kit/releases/download/v1.1.0/CHECKSUMS.sha256
- **整包 SHA-256**：`554CE62C7D25A1B0E8B59900BA22C56F6A27F614F3C0D33E2A6A58D883EACEC4`

> **免折腾提示**：不需要会用 `git`！直接点上方压缩包直链下载（若网络访问 GitHub 较慢，可开代理或用常用下载器拉取），**落盘后先核对 SHA-256 严格等于 `554CE62C7D25A1B0E8B59900BA22C56F6A27F614F3C0D33E2A6A58D883EACEC4`** 再解压；然后把整个解压目录交给你的本机 AI（Claude Code / Antigravity / Cursor / Codex / Hermes / Trae）并复制下方提示词即可全自动跑通！
<!-- DIRECT_DOWNLOAD_END -->


> **Zero silent `DIRECT` fallback. Zero auto-relaxed baselines. Full-stack backend fail-closed proxy fuse + real-time Liquid-Glass multi-instance desktop monitor + 365-day drift journal + ASN risk scoring.**  
> **Windows 全栈故障封闭（Fail-Closed）代理保险丝与全端液态玻璃监控面板：支持 Claude Desktop / Antigravity / 任意桌面客户端的单路与多路隔离守卫，出口/DNS 漂移即熔断、自带 365 天环境变动审计日志与跨 ASN/跨国风控打分！**

```text
Desktop Client(s) (Claude / Antigravity / Any Proxy-Aware App)
        │  Explicit Loopback HTTP CONNECT (--proxy-server / Policy)
        ▼
┌────────────────────────────────────────────────────────────────────┐
│  BACKEND: Fail-Closed Proxy Fuse (guard/)                          │
│  • guard.py / relay.py / policy.py  (Baseline Config & Lease Gate) │
│  • pinned_guard.py                  (Single-Leaf Numeric-DoH IPv4) │
│  • diagnostics/src/diagnose.py      (61-Test Read-Only CLI Audit)  │
└───────────────────────────────┬────────────────────────────────────┘
                                │ Loopback Read-Only GET /state
                                ▼
┌────────────────────────────────────────────────────────────────────┐
│  FRONTEND: Full-Stack Multi-Instance Monitor (monitor/)            │
│  • ui/monitor_ui.py                 (4K DPI-Aware Liquid-Glass UI  │
│                                      + 3D Quartz-Glass Fuse Tubes) │
│  • collector.py + monitor_model.py  (Green/Amber/Red Freshness)    │
│  • envjournal.py                    (365-Day Drift Audit Journal)  │
│  • geo_enrich.py                    (ASN / Country Risk Scoring)   │
└────────────────────────────────────────────────────────────────────┘
```

## Full-Stack Components

| Layer | Directory | What It Does |
|---|---|---|
| **Fail-Closed Fuse Engine** | [`guard/`](./guard) | Dedicated loopback HTTP CONNECT relay (`guard.py`, `relay.py`, `policy.py`, `prepare.py`) + single-leaf numeric-DoH pinned-IPv4 guard (`pinned_guard.py`, `route.example.json`). Starts closed, enforces SHA fingerprints + exit IP + DNS allowlist + lease expiry, kills active tunnels on drift. |
| **Read-Only Diagnostics** | [`diagnostics/`](./diagnostics) | Offline-by-default (opt-in `--online`) Windows proxy/environment auditor with **61 passing unit tests**. |
| **Multi-Instance Liquid-Glass Monitor** | [`monitor/`](./monitor) | Full-stack read-only desktop monitor UI (`ui/monitor_ui.py`, 4K Per-Monitor V2 crisp Liquid-Glass rendering with 3D borosilicate quartz-glass fuse tubes, live running-client detection & tray traffic-light status), 365-day drift journal (`envjournal.py`), and async IP/ASN risk enricher (`geo_enrich.py`). |
| **Deployment & Verification** | [`deployment/`](./deployment), [`scripts/`](./scripts), [`docs/`](./docs) | PowerShell launchers, SHA-256 package verifier, official client signature verifier, and full CLI/architecture contracts. |

## Quick Start

```bash
git clone https://github.com/diaomaonoble/windows-proxy-fuse-kit.git
cd windows-proxy-fuse-kit
pip install psutil pyyaml Pillow

# 1. Run read-only diagnostics unit tests (61 tests)
PYTHONPATH=diagnostics/src python -m unittest discover -s diagnostics/tests -p "test_*.py"

# 2. Run monitor model, drift journal & ASN risk unit tests
PYTHONPATH=monitor python -m unittest discover -s monitor -p "test_*.py"

# 3. Run offline read-only environment check (makes zero system changes)
python diagnostics/src/diagnose.py
```

> **交给 AI 全自动部署、绑定你自己的代理基准并拉起全端面板？** 直接复制 [PROMPTS_FOR_AI.md](./PROMPTS_FOR_AI.md) 里的提示词！

## Honest Security & Capability Boundaries
- **Source-only release**: Contains **no** proxy subscriptions, credentials, prebuilt `.exe` binaries, or Mihomo executables. Users supply their own legal proxy configuration and official Mihomo binary.
- **Fail-closed scope**: Protects connections routed through the loopback fuse relay; not a kernel-level whole-machine firewall for apps that ignore proxy settings or bypass via UDP/IPv6/VM.
- **No anti-ban guarantee**: Provides deterministic baseline pinning, drift detection, and audit logging — not a platform ToS bypass.

## ⭐ 支持与交流

如果这套全栈故障封闭保险丝和液态玻璃监控面板帮你的多路桌面环境稳住了线路，欢迎顺手点一下右上角的 **⭐ Star** 收藏防走丢！  
欢迎在 [Issues](https://github.com/diaomaonoble/windows-proxy-fuse-kit/issues) 反馈适配场景或提交改进 PR。

## License
MIT (see [THIRD_PARTY_NOTICES.md](./THIRD_PARTY_NOTICES.md) for upstream notices).
