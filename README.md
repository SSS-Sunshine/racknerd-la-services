# Los Angeles Dual-Node Proxy Subscription & Ops Tooling (`racknerd-la-services`)

公开脱敏版双节点（主用 + 备用）s-ui / Sing-Box 订阅聚合、全链路防泄露分流规则、月度配额重置、短期 IP 证书自动重载、零损耗 `nftables` 共享 Fail2ban 黑名单与自建 GeoX 镜像工具包。

## 核心特性（2026-12-26 现网同步版）

- **双节点极简订阅聚合（`src/subscription_proxy.py`）**
  - 默认输出完整 Clash Meta / Mihomo YAML（兼容 `?format=json` 与 `?format=raw`），支持同时聚合主用节点与备用节点（备用节点不可达时自动优雅降级）。
  - 极简单策略组 `节点选择` + 14+ 个离线内联 `rule-providers`（零第三方远程规则集依赖）。
  - **全链路 AI / IPv6 / WebRTC / QUIC 防泄露**：`strict-route` + `fake-ip-range6` + `store-fake-ip` + `respect-rules` 海外 DoH + 拦截浏览器偷走国内 DoH/DoT + 全局 STUN/TURN & 非 53/443 UDP 进代理 + 海外站点 QUIC (`UDP/443`) 阻断 + `GEOIP,CN,国内直连,no-resolve`。
  - **体验与省流优化**：国内直连双栈自适应（`ip-version: dual`）、学术期刊与顶会默认直连（规避机房 CF 验证与保留校园网权限，同时 Google Scholar / Sci-Hub / HuggingFace 等被墙学术工具置顶代理）、国内券商/股票软件与游戏下载 CDN 直连。
- **6 天 Let's Encrypt 短期 IP 证书自动重载（`deploy/certbot/`）**
  - `restart-s-ui-tuic.sh`：解决 `sing-box` 不热重载符号链接证书导致周期性 TUIC 超时的问题。
  - `uslite-cert-reload.sh`：双文件临时落盘 + 原子 `mv` 替换，杜绝证书/私钥替换瞬间失配。
- **双机零损耗 `nftables` 共享 Fail2ban 黑名单（`scripts/shared_ban_sync.py`、`ban_sync_peer.*`）**
  - O(1) 内核哈希集合 `inet shared_f2b`，通过受限 forced-command SSH 密钥每 10 分钟双向同步。
- **systemd-networkd 持久化独享 IPv6 池（`deploy/networkd/60-ipv6-pool.conf.example`）**
  - 由 `systemd-networkd` 原生托管多地址与 `PreferredLifetime=0`，避免 `systemd`/`netplan` 更新重启时冲掉一户一 IPv6 出站地址。
- **每日自动原子更新 GeoX 镜像（`scripts/update_geox_db.sh` + `deploy/systemd/geox-update.*`）**
  - 校验 MMDB 元数据后再原子替换 `geoip.dat`、`geosite.dat`、`country.mmdb`、`GeoLite2-ASN.mmdb`。
- **自然月流量配额自动重置（`src/monthly_reset.py`、`scripts/monthly_reset.sh`）**

## 脱敏与安全边界（Public Safe）

- 真实服务器 IPv4/IPv6、域名、数据库、用户标识、UUID、密码、私钥、证书、面板隐藏路径、WebSocket 路径与运行日志**全部排除**。
- 所有示例 IP 均使用 RFC 5737 (`192.0.2.0/24`、`198.51.100.0/24`) 与 RFC 3849 (`2001:db8::/32`) 文档地址；运行期真实值一律通过 `/etc/racknerd-la-services.env` 注入。
- 代理日志与 502 错误响应已做路径脱敏，避免客户端订阅 Token 写入日志。
- `scripts/check_secrets.py` 与 GitHub Actions CI 在每次推送前强制执行敏感信息与公网生产 IP 扫描。

## 本地校验

```bash
python -m pip install -r requirements.txt
python scripts/check_secrets.py
python -m unittest discover -s tests -v
```

部署与排障说明见 [docs/deployment.md](docs/deployment.md) 和 [docs/operations.md](docs/operations.md)。

## License

Released under the [MIT License](LICENSE).
