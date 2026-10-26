# 洛杉矶服务器订阅与服务代码

私有运维代码仓库，收录从生产服务器提取并脱敏的自定义订阅、配额重置、systemd和
证书续期集成。导出日期：2026-10-26。此目录是独立Git仓库，不包含上层工作区历史。

## 包含内容

- `src/subscription_proxy.py`：s-ui订阅兼容服务，默认完整Clash YAML，兼容raw/JSON。
- `src/monthly_reset.py`：每自然月额度重置；累计历史流量并重新启用额度用户。
- `scripts/monthly_reset.sh`：停止写入、执行重置、恢复服务。
- `deploy/systemd/`：s-ui、订阅服务、重置service和timer。
- `deploy/certbot/`：订阅、Caddy和1Panel证书部署钩子。
- `deploy/caddy/Caddyfile.example`：HTTP-01、VLESS WebSocket及测速站的脱敏模板。
- `tests/`：不含生产凭据的离线回归测试。
- `scripts/check_secrets.py`：提交前敏感信息与禁入文件检查。
- `docs/`：部署、规则设计、故障诊断和源文件哈希清单。

订阅功能包括TUIC优先、同协议IPv6优先/IPv4回退、独立用户、国内/阿里直连、
OpenAI登录域名固定代理及UDP/443防直连、GEO每24小时更新、节点选择缓存、warning日志。

## 脱敏边界

数据库、真实订阅、用户标识、UUID、密码、私钥、证书、面板安全路径、WebSocket隐藏
路径、生产IP/域名、抓包和日志均不入库。地址使用RFC文档地址，运行值从环境变量提供。
生产文件SHA256仅用于核对来源，不可用来还原凭据。导出版本额外脱敏请求日志及错误响应，
避免订阅路径进入运行日志。

## 验证

```bash
python -m pip install -r requirements.txt
python -m unittest discover -s tests -v
python scripts/check_secrets.py
```

本仓库不是完整服务器镜像。s-ui、sing-box、Caddy、Certbot、1Panel及LibreSpeed是
上游软件，通过官方渠道安装，遵守各自许可证；未将二进制或第三方整仓复制到此处。
生产导出记录的s-ui基线为1.5.5/sing-box1.13.18，升级前需重新验证协议互操作和DB schema。
私有仓库本身不自动授予外部人员许可证，未额外指定开源许可证。

部署步骤见 [docs/deployment.md](docs/deployment.md)，故障与限制见
[docs/operations.md](docs/operations.md)。
