# 洛杉矶服务器订阅与服务代码

这是给独立 VPS 使用的部署分享包。以私有仓库提交 `63d575f` 的脱敏版本为基础，
补上局域网 TUN 绕过、IPv4 单栈模板和新机部署步骤。解压后从
[部署手册](docs/deployment.md) 开始。包内不含 Git 历史。

## 包含内容

- `src/subscription_proxy.py`：s-ui订阅兼容服务，默认完整Clash YAML，兼容raw/JSON。
- `src/monthly_reset.py`：每自然月额度重置；累计历史流量并重新启用额度用户。
- `scripts/monthly_reset.sh`：停止写入、执行重置、恢复服务。
- `deploy/systemd/`：s-ui、订阅服务、重置service和timer。
- `deploy/certbot/`：订阅、Caddy和1Panel证书部署钩子。
- `deploy/caddy/`：首次证书签发、IPv4 单栈和双栈 Caddy 模板。
- `deploy/server.env.example`：订阅服务环境变量模板。
- `deploy/clash/routing-rules.example.yaml`：生产分流规则的脱敏参考片段。
- `tests/`：不含生产凭据的离线回归测试。
- `scripts/check_secrets.py`：提交前敏感信息与禁入文件检查。
- `docs/`：部署、规则设计、故障诊断及原始归档的来源清单。来源清单对应
  基线提交，分享包中修改过的文件以外部 ZIP 校验值为准。

订阅功能包括TUIC优先、同协议IPv6优先/IPv4回退、独立用户、国内/阿里直连、
OpenAI登录域名固定代理及UDP/443防直连、WebRTC STUN/TURN 与公网 UDP 统一代理、
GEO每24小时更新、节点选择缓存、warning日志。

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
生产导出记录的 s-ui 基线为 1.5.5 和 sing-box 1.13.18。新机可从上游选择维护中的版本，
先用测试用户验证该版本生成的订阅和数据库结构，再启用月度配额功能。
私有仓库本身不自动授予外部人员许可证，未额外指定开源许可证。

部署步骤见 [docs/deployment.md](docs/deployment.md)，故障与限制见
[docs/operations.md](docs/operations.md)。
