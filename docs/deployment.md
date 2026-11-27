# 部署与恢复

适用于朋友自有的 Ubuntu/Debian VPS。准备公网 IPv4 和 SSH 管理权限。只有已经验证
公网 IPv6 可入站时才使用双栈模板。示例地址是文档保留地址，安装时填入新服务器地址。
以下命令从解压后的包根目录执行，系统级命令以 root 运行。

## 依赖与端口

Python3.10+、PyYAML、systemd、s-ui、sing-box、Caddy、Certbot。保留一个可用SSH
会话，修改网络后新建SSH验证。服务器通常约1GiB内存，不引入额外容器控制面。

| 端口 | 用途 |
| --- | --- |
| 22/TCP | SSH |
| 80/TCP | Caddy提供Certbot webroot HTTP-01 |
| 443/TCP | Caddy HTTPS及隐藏路径VLESS WebSocket |
| 443/UDP | TUIC v5 |
| 57632/TCP | s-ui VLESS WS，仅回环 |
| 8443/TCP | HTTPS订阅兼容服务 |
| 46117/TCP | s-ui原生订阅，仅回环 |
| 2095/TCP | s-ui 面板的 upstream 默认值示例，优先仅通过 SSH 转发访问 |

先保留 SSH 管理端口。云安全组和操作系统防火墙允许公网 `80/TCP`、`443/TCP` 和
`8443/TCP`。启用 TUIC 才需要额外允许 `443/UDP`。回环端口 `46117` 和
`57632` 留在本机。

## 1. 安装基础软件

安装 `python3`、`python3-yaml`、`curl`、Caddy，以及支持 IP 地址 webroot
签发的 Certbot 5.4 或更高版本。运行 `certbot --version` 核对版本。按 s-ui
上游文档安装 Linux 版，记录安装位置，首次登录立即修改初始管理员凭据。
[s-ui 上游安装说明](https://github.com/alireza0/s-ui/blob/main/README.md) ·
[Certbot IP 证书指南](https://letsencrypt.org/2026/03/11/shorter-certs-certbot)

面板默认端口或路径可能因版本和安装配置而异。比如远程面板监听 `2095`，可在自己
的电脑执行 `ssh -L 2095:127.0.0.1:2095 <管理员>@<VPS地址>`，再从浏览器访问
本地转发端口和安装时设置的面板路径。

## 2. 配置 Caddy 并签发 IP 证书

先安装独立的环境文件和 systemd drop-in，再编辑环境文件。WS 路径可用
`openssl rand -hex 24` 生成，在值前加一个斜杠。在仅 IPv4 的机器上清空
`SERVER_IPV6`，并从 bootstrap 模板首个站点标签删除逗号及 IPv6 部分。
有现成 Caddy 站点时，将模板中的站点块合并到已有配置并备份原文件。

```bash
install -m 0600 deploy/caddy/caddy.env.example /etc/racknerd-caddy.env
install -D -m 0644 deploy/caddy/racknerd-env.conf /etc/systemd/system/caddy.service.d/racknerd-env.conf
install -d -m 0755 /var/lib/letsencrypt
install -m 0644 deploy/caddy/Caddyfile.acme-bootstrap.example /etc/caddy/Caddyfile
# 编辑 /etc/racknerd-caddy.env，填入真实 IP、WS 路径；IPv4-only 时编辑 bootstrap 站点标签。
systemctl daemon-reload
systemctl restart caddy
```

先确认服务器的公网 IP 在 `80/TCP` 上能提供验证文件，再签发。用固定的证书名称
`la-proxy` 简化后续证书路径配置。下列命令从刚填写的环境文件读取地址。

```bash
. /etc/racknerd-caddy.env
ip_args=(--ip-address "$SERVER_IPV4")
if [ -n "$SERVER_IPV6" ]; then
    ip_args+=(--ip-address "$SERVER_IPV6")
fi
certbot certonly --webroot -w /var/lib/letsencrypt \
    --preferred-profile shortlived --cert-name la-proxy "${ip_args[@]}"
RENEWED_LINEAGE=/etc/letsencrypt/live/la-proxy sh deploy/certbot/reload-librespeed-caddy.sh
```

签发后，双栈使用 `deploy/caddy/Caddyfile.example`，仅 IPv4 使用
`deploy/caddy/Caddyfile.ipv4.example`。这两个模板在网站根路径返回一个简单
的 HTTP 200。如果另行部署了测速站，再把该路径改为反代自己的测速后端。
如果不是新机，执行下方命令前先把站点块合并到现有 Caddyfile，再验证并安装合并后的文件。

```bash
. /etc/racknerd-caddy.env
template=deploy/caddy/Caddyfile.ipv4.example
if [ -n "$SERVER_IPV6" ]; then
    template=deploy/caddy/Caddyfile.example
fi
(
    set -a
    . /etc/racknerd-caddy.env
    set +a
    caddy validate --adapter caddyfile --config "$template"
) && install -m 0644 "$template" /etc/caddy/Caddyfile && systemctl restart caddy
```

## 3. 在 s-ui 配置节点与原生订阅

1. **VLESS 入站**使用 WebSocket，监听 `127.0.0.1:57632`。后端关闭 TLS，flow
   留空，WS 路径与 Caddy 的 `VLESS_WS_PATH` 一致。对外公布公网地址、端口
   `443`、WS 与 TLS，证书由 Caddy 提供。
2. **TUIC 入站**监听公网 `443/UDP`，双栈使用 `::`，IPv4 单栈使用
   `0.0.0.0`。开启 TLS 1.3，使用 `la-proxy` 的证书和私钥，可设置
   ALPN `h3`、BBR 和 native relay。客户端 TLS 校验保持开启。
3. 为实际使用者分别创建 Client，给每人生成新的 UUID、TUIC 密码和订阅标识。
   先用一个测试用户验证两种协议。每个协议公布一个源节点即可。双栈部署时，如果
   源节点只公布 IPv6，兼容服务会补 IPv4。仅 IPv4 时，入站发布地址填写 IPv4。
4. s-ui 的原生订阅监听 `127.0.0.1:46117`，使用 HTTP。保留自己生成的订阅路径。
   面板里如需显示公网基址，将公布地址配置为 `https://<公网地址>:8443` 下
   相同的订阅路径。原生端口继续监听回环。
5. 在 s-ui 的 Clash 分流设置中配置所需基础规则，最终规则用 `MATCH,Proxy`，
   兼容服务会把它指向生成的顶层组。参考片段见
   [分流规则](../deploy/clash/routing-rules.example.yaml)，其中的公网地址是
   占位符，`DIRECT-V6` 和 `美国洛杉矶` 由兼容服务生成。

## 4. 安装订阅兼容服务并验收

```bash
install -m 0600 deploy/server.env.example /etc/racknerd-la-services.env
install -D -m 0755 src/subscription_proxy.py /usr/local/libexec/s-ui-clash-sub-proxy.py
install -m 0644 deploy/systemd/s-ui-clash-sub-proxy.service /etc/systemd/system/
# 编辑 /etc/racknerd-la-services.env 后再启动。
systemctl daemon-reload
systemctl enable --now s-ui-clash-sub-proxy.service
systemctl status --no-pager s-ui-clash-sub-proxy.service
```

环境文件中填入公网 IPv4、可用的 IPv6、实际 s-ui 数据库路径，以及
`/etc/letsencrypt/live/la-proxy/fullchain.pem` 和
`/etc/letsencrypt/live/la-proxy/privkey.pem`。仅 IPv4 时设置 `SERVER_IPV6=`。
面板已安装时沿用其 systemd unit。`deploy/systemd/s-ui.service` 是归档参考。

用自己生成的测试订阅链接做 HTTPS GET，再导入 Clash，分别选中 TUIC 和 VLESS
访问外网并检查出口 IP。测试 IPv4 时明确选 IPv4 节点。双栈则再检查 IPv6 主节点
及回退。需要测试局域网绕过时，检查客户端 TUN 运行配置是否保留排除网段。

## 5. 配置续期与可选月度配额

为 IP 证书启用自动续期。只有一张相关证书的 VPS 可安装包内的 Caddy 和订阅续期
钩子到 `/etc/letsencrypt/renewal-hooks/deploy/`。如果 VPS 有其他证书，先将
钩子限制为 `RENEWED_LINEAGE=/etc/letsencrypt/live/la-proxy` 时才执行，防止
其他证书续期覆盖 Caddy 副本。仅在部署了 1Panel 并确认它的证书路径后才使用
对应钩子。运行 `certbot renew --dry-run` 核对验证路径，正式续期后比较服务实际
提供的证书序列号。

若需要月度配额，把 `src/monthly_reset.py` 安装为
`/usr/local/libexec/s-ui-reset-shared-clients-monthly.py`，把
`scripts/monthly_reset.sh` 安装为 `/usr/local/libexec/s-ui-reset-shared-monthly.sh`，
权限均为 0755。将对应 service 和 timer 复制到 `/etc/systemd/system/`。
在数据库副本先跑 `monthly_reset.py --db <副本> --check`。模板策略是所有 Client
同组、每人每月 1000 GiB、账户永不过期，并于北京时间每月 1 日重置。
重置任务还会重新启用组内所有用户，包括手动停用者。接受该策略并测试通过后，
再启用 `s-ui-shared-clients-monthly-reset.timer`。

## 变更与回滚

先备份脚本、unit、UFW，DB用s-ui backup或SQLite backup API并做integrity_check。
修改JSON RawMessage列时用SQLite BLOB。订阅修改仅重启订阅服务；数据库恢复才
停s-ui。先保存故障状态再恢复最近已验证副本，不重置整机、不覆盖无关Client。
