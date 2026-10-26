# 部署与恢复

代码已参数化，不能原样覆盖生产文件后省略环境配置。先在隔离环境完成验证。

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
| 8989/TCP | 测速后端，暴露按本机防火墙决定 |

## 安装自定义文件

1. 安装并配置上游s-ui；生成新的独立用户凭据，不能从本仓库恢复生产账号。
2. 把 `deploy/server.env.example` 复制至 `/etc/racknerd-la-services.env`，填写
   本机地址与证书路径并设为root:root 0600。此文件不能提交。
3. 把 `src/subscription_proxy.py` 安装为
   `/usr/local/libexec/s-ui-clash-sub-proxy.py`；把 `src/monthly_reset.py` 安装为
   `/usr/local/libexec/s-ui-reset-shared-clients-monthly.py`。
4. 把 `scripts/monthly_reset.sh` 安装为
   `/usr/local/libexec/s-ui-reset-shared-monthly.sh`，脚本0755；service/timer复制至
   `/etc/systemd/system/`。
5. 初次部署先只启用订阅服务，验证TLS及匿名错误路径。月度脚本先在DB副本运行
   `python monthly_reset.py --db /path/to/copy.db --check`，确认业务策略后启用timer。
6. 当前月度策略是所有Client处于 `monthly-1000gb`、每月1000GiB、永久有效，
   北京时间1日00:00重置，并重新启用。修改GROUP/LIMIT时必须同步业务策略；脚本
   对组不完整、配额或expiry不匹配会拒绝运行。
7. Caddy使用独立环境配置提供 `SERVER_IPV4`、`SERVER_IPV6`、`VLESS_WS_PATH`；
   隐藏路径必须是新生成的私密值。模板只包含订阅代理相关站点，其他网站另行合并。
8. VLESS配置WebSocket后不可保留Vision flow；TUIC保持h3、TLS1.3、BBR、native
   relay，证书校验开启。使用s-ui API管理，别把真实生成配置提交进仓库。

## 证书

IP证书同时包含IPv4和IPv6 SAN。HTTP-01由80的webroot提供；证书源由
`RENEWED_LINEAGE` 指定，模板路径必须替换。订阅服务使用证书live路径；Caddy/
1Panel使用副本，部署钩子更新副本并reload/restart消费者。可选消费者未安装时不要
启用其hook。在获得证书签发授权后测试续期dry-run并比较每个服务实际serial。

## 变更与回滚

先备份脚本、unit、UFW，DB用s-ui backup或SQLite backup API并做integrity_check。
修改JSON RawMessage列时用SQLite BLOB。订阅修改仅重启订阅服务；数据库恢复才
停s-ui。先保存故障状态再恢复最近已验证副本，不重置整机、不覆盖无关Client。
