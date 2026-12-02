# Network Check

Network Check 在本机 macOS 上读取网络设置并测量当前出口。面板按钮直接调用本地 MCP 工具，首次打开页面时仅加载面板状态。首版需要 macOS、Node.js 22 或更新版本，以及已登录的 Codex 桌面端。Apple Silicon 已执行本机测试。

## 打开与检测

安装后，在 Codex 的侧栏里打开 **Network Check**，或在本机会话的侧面板寻找同名入口。也可以打开 [Network Check 面板](codex://plugins/codex-network-check@network-check-local/app/open_panel)。入口的展示取决于 Codex 客户端版本和工作区策略。

- **仅本机检查**读取接口、默认路由、参考目的地路由、代理和分流 DNS。此模式不发外网探测。
- **开始完整检测**测量 IPv4、IPv6、公网地区与 ASN、权威 DNS 观测、各平台的 IP 信誉。每个公网地址会去重，部分平台失败时保留已有结果。
- **目标网站 DNS**在完整检测中通过 macOS 系统解析器查询 Google、YouTube、GitHub 和 Claude。页面和 JSON 报告记录每个地址的地址族、类型和路由。四个域名的所有返回地址均为常见 Fake-IP 地址并路由到隧道，且检测前后网络稳定时，显示「正常（本机）」。遇到公网地址、无解析结果或无隧道路由时显示「证据不足」。
- **对比上次**对比同一模式的两次检测。报告在当前本机检测进程中保留，导出和保存直连基准需要点击。
- **显示完整地址**在面板里查看原始地址。JSON 导出跟随当前的遮蔽选择。插件不把报告写入对话文本。
- **检测与泄漏判定设置**可设公网探测路径、预期代理、IPv6 策略和允许的解析器／出口地址。已知为直连时可以手动保存基准，检测器不会切换现有线路。

## 如何解释报告

IPv4／IPv6 的探测路径与外部回显地址族分开记录。自动模式优先使用已路由的隧道，其次使用受支持的本机 HTTPS 或 SOCKS 代理。遇到 PAC、外部代理或无法判断的专用设置时，面板会请你确认探测路径。选择系统路由时，显式 HTTP／PAC 代理不会应用。

DNS 观测通过随机测试名和 dnscheck.tools 的权威服务器完成。配置里的 DNS 地址和实际递归解析器地址可以不同，例如路由器或本机代理转发查询。检测报告只覆盖本机探测进程的这次路径。Edge 安全 DNS、WebRTC 和其它应用的代理分流需要在相应应用中另测。显式 HTTPS 代理的回显可用来检查代理出口，但无法单凭它确认本机 IPv6 有无旁路。

目标网站检测使用系统 DNS，不访问这些网站。Fake-IP 路由可验证本机隧道接管。后续由哪个递归解析器查询目标域名，取决于代理软件和节点；随机域名的外部观测独立保留。

地区、ASN 和运营商以各平台可用的结果并列显示。Scamalytics、IP2Location、FFraud 和 IPQuery 是风险分，越低越好。ips.al 与 [Net.Coffee](https://ip.net.coffee/ip/) 是信誉或信任分，越高越好。Net.Coffee 的结果位于每个出口 IP 的评分表末尾，也随 JSON 报告导出。超时、限流、连接失败和平台无分数均单独显示。

完整检测会访问 ipify、icanhazip、dnscheck.tools，以及上述信誉服务。信誉服务接收待查公网 IP。接口地址、路由和预期规则由本机读取或保存。插件不读取 FlClash 配置或凭据，不安装后台守护进程。手动保存的策略和直连基准位于 `~/Library/Application Support/Codex Network Check/policy.json`。

## 本地安装

解压后，在插件目录运行 `node scripts/install.mjs`。安装器把打包后的服务注册到本机 Codex，运行时不需要安装 npm 依赖。若 `codex` 不在 PATH，可以设置 `NETWORK_CHECK_CODEX` 指向本机 CLI。卸载时在 Codex 插件列表移除 **Network Check**。

开发时运行 `npm ci`、`npm run build` 和 `npm test`。发布 ZIP 包含源码及已构建的面板、MCP 服务。

- [OpenAI 插件侧栏与会话面板](https://developers.openai.com/plugins/build/extensions)
- [DNS 观测方式](https://dnscheck.tools/help)
