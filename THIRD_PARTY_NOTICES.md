# 第三方组件与许可

本套件的原创诊断/中继/部署辅助源码按随附 `LICENSE.txt` 使用；第三方组件以各自原许可证为准。

- Mihomo 1.19.32：独立可执行程序，来自 MetaCubeX/mihomo 官方 GitHub 发布。随附 GPL-3.0 许可证及该精确 tag 的完整对应上游源码归档。未修改核心，辅助工具通过公开本地 HTTP 接口与它通信，不把 Mihomo 嵌入自编 Python 进程。公开源码的第三方依赖与构建说明仍按上游项目处理。
- Python 3.13.0：冻结 EXE 内嵌解释器、标准库及运行依赖，Python/PSF 及其第三方 notices 见 `third_party/licenses/Python-LICENSE.txt`。
- psutil 7.2.2、PyYAML 6.0.3、websocket-client 1.9.0：实际运行依赖随 EXE 冻结；许可证各在同名目录。
- PyInstaller 6.20.0：构建工具；其 bootloader 随 EXE 分发，许可与分发例外见 `third_party/licenses/pyinstaller/COPYING.txt`。
- requests/certifi/urllib3/charset-normalizer/idna 的许可也保留，供构建环境中可能被打包 hook 发现的传递组件查阅；出现在清单不等于本项目主动调用这些库。具体嵌入模块和二进制见 `evidence/frozen-inventory.json`。
- Windows PowerShell、curl 由接收方操作系统提供，本包不复制这两个系统程序。冻结 EXE 内包含 Python 所需的 Microsoft VC/UCRT 运行组件；其再分发限制与版权须一并遵守，见 Python-LICENSE.txt 中 Microsoft Distributable Code 章节。这些组件不受本项目 MIT 授权重新许可。
- Claude Desktop 是 Anthropic 的商用软件。**本包不包含该软件的 EXE、MSIX、ASAR 或提取代码**；下载 helper 仅从官方服务取回并验证身份，实际使用受厂商条款约束。不附账号、代理订阅、Cookie、激活或付费权限。

上游地址及官方资产 SHA256 见 `third_party/PROVENANCE.json`。第三方许可中的作者署名、邮箱和版权声明属于合法必须保留的原文，不是本包作者个人资料。
