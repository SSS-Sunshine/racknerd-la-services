#!/usr/bin/env python3
import base64
import copy
from datetime import datetime
import http.server
import ipaddress
import json
import os
import socket
import sqlite3
import ssl
import urllib.error
import urllib.parse
import urllib.request
from zoneinfo import ZoneInfo

import yaml


LISTEN_HOST = os.environ.get("LISTEN_HOST", "::")
LISTEN_PORT = int(os.environ.get("LISTEN_PORT", "8443"))
UPSTREAM = os.environ.get("UPSTREAM", "http://127.0.0.1:46117")
CERT_FILE = os.environ.get("CERT_FILE", "/etc/letsencrypt/live/example/fullchain.pem")
KEY_FILE = os.environ.get("KEY_FILE", "/etc/letsencrypt/live/example/privkey.pem")
SUI_DB_FILE = os.environ.get("SUI_DB_FILE", "/usr/local/s-ui/db/s-ui.db")
IPV4_FALLBACK_HOST = os.environ.get("SERVER_IPV4", "192.0.2.10")
IPV6_HOST = os.environ.get("SERVER_IPV6", "2001:db8::10")
PUBLISHED_FALLBACK_PORT = int(os.environ.get("PROXY_PORT", "443"))
TOP_GROUP_NAME = os.environ.get("TOP_GROUP_NAME", "美国洛杉矶")
NODE_NAME_PREFIX = os.environ.get("NODE_NAME_PREFIX", "自建 VPS")
DIRECT_V6_NAME = "DIRECT-V6"
DIRECT_LA_RULES = {
    f"IP-CIDR,{IPV4_FALLBACK_HOST}/32,DIRECT,no-resolve",
}
if IPV6_HOST:
    DIRECT_LA_RULES.add(f"IP-CIDR6,{IPV6_HOST}/128,DIRECT,no-resolve")
LAN_BYPASS_CIDRS = (
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "169.254.0.0/16",
)
LAN_DIRECT_RULES = {
    "DOMAIN-SUFFIX,local,DIRECT",
    "DOMAIN-SUFFIX,lan,DIRECT",
    "IP-CIDR,127.0.0.0/8,DIRECT,no-resolve",
    "IP-CIDR,100.64.0.0/10,DIRECT,no-resolve",
}
LOCAL_MULTICAST_AND_IPV6 = (
    "IP-CIDR,224.0.0.0/4,DIRECT,no-resolve",
    "IP-CIDR,255.255.255.255/32,DIRECT,no-resolve",
    "IP-CIDR6,::1/128,DIRECT,no-resolve",
    "IP-CIDR6,fe80::/10,DIRECT,no-resolve",
    "IP-CIDR6,ff00::/8,DIRECT,no-resolve",
)
WEBRTC_ROUTE = (
    r"OR,((DOMAIN-REGEX,(^|\.)(stun|turn)[0-9]*[.-]),"
    "(DST-PORT,3478-3481),(DST-PORT,5349),(DST-PORT,19302-19309)),"
    + TOP_GROUP_NAME
)
PUBLIC_UDP_ROUTE = f"NETWORK,UDP,{TOP_GROUP_NAME}"
DIRECT_V6_RULES = {
    "DOMAIN-SUFFIX,bing.com,DIRECT",
    "DOMAIN-SUFFIX,bing.net,DIRECT",
    "DOMAIN-SUFFIX,bing123.com,DIRECT",
    "DOMAIN-SUFFIX,msedge.net,DIRECT",
    "DOMAIN-SUFFIX,msn.com,DIRECT",
    "DOMAIN-SUFFIX,aliyun.com,DIRECT",
    "DOMAIN-SUFFIX,aliyuncs.com,DIRECT",
    "DOMAIN-SUFFIX,alibabacloud.com,DIRECT",
    "DOMAIN-SUFFIX,aliyun-inc.com,DIRECT",
    "DOMAIN-SUFFIX,alibabadns.com,DIRECT",
    "DOMAIN-SUFFIX,alidns.com,DIRECT",
    "DOMAIN-SUFFIX,aliyundrive.com,DIRECT",
    "DOMAIN-SUFFIX,alicdn.com,DIRECT",
    "GEOSITE,aliyun,DIRECT",
    "DOMAIN-SUFFIX,edu.cn,DIRECT",
    "DOMAIN-SUFFIX,ac.cn,DIRECT",
    "DOMAIN-SUFFIX,cn,DIRECT",
    "GEOIP,CN,DIRECT",
}
GROUP_NAMES = {
    "vless": "VLESS 自动｜TCP 稳定｜IPv6 优先",
    "tuic": "TUIC 自动｜UDP 高速｜IPv6 优先",
}
HOP_BY_HOP = {
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailers",
    "transfer-encoding",
    "upgrade",
}
RESET_TIMEZONE = ZoneInfo("Asia/Shanghai")


def next_month_reset_timestamp(now=None):
    current = now or datetime.now(RESET_TIMEZONE)
    if current.month == 12:
        year, month = current.year + 1, 1
    else:
        year, month = current.year, current.month + 1
    return int(datetime(year, month, 1, tzinfo=RESET_TIMEZONE).timestamp())


def subscription_userinfo_with_reset(value):
    fields = [field.strip() for field in value.split(";") if field.strip()]
    for index, field in enumerate(fields):
        key, separator, current_value = field.partition("=")
        if key.strip().lower() != "expire" or not separator:
            continue
        if current_value.strip() not in {"", "0"}:
            return value
        fields[index] = f"expire={next_month_reset_timestamp()}"
        return "; ".join(fields)
    fields.append(f"expire={next_month_reset_timestamp()}")
    return "; ".join(fields)


def canonical_ip(value):
    candidate = str(value).strip()
    if len(candidate) >= 2 and candidate[0] == candidate[-1] == "'":
        candidate = candidate[1:-1]
    if candidate.startswith("[") and candidate.endswith("]"):
        candidate = candidate[1:-1]
    try:
        return ipaddress.ip_address(candidate).compressed
    except ValueError:
        return value


def active_inbound_protocols():
    database = sqlite3.connect(
        f"file:{SUI_DB_FILE}?mode=ro",
        uri=True,
    )
    try:
        return {
            row[0]
            for row in database.execute(
                "SELECT DISTINCT type FROM inbounds"
            )
        }
    finally:
        database.close()


def is_ipv6_proxy(proxy):
    try:
        return ipaddress.ip_address(str(proxy.get("server", ""))).version == 6
    except ValueError:
        return False


def protocol_group(name, proxies):
    return {
        "name": name,
        "type": "fallback",
        "proxies": [proxy["name"] for proxy in proxies],
        "url": "https://www.gstatic.com/generate_204",
        "interval": 60,
        "lazy": False,
    }


def ipv4_name(name):
    if "IPv6" in name:
        return name.replace("IPv6", "IPv4")
    return name + "-IPv4"


def node_display_name(protocol, ipv6):
    if protocol == "vless":
        protocol_name = "VLESS"
        transport = "443/TCP"
        ipv4_name = "VLESS IPv4｜TCP 稳定｜手动备用"
    elif protocol == "tuic":
        protocol_name = "TUIC v5"
        transport = "443/UDP"
        ipv4_name = "TUIC IPv4｜UDP 高速｜手动备用"
    else:
        raise ValueError(f"Unsupported display protocol: {protocol}")
    if not ipv6:
        return ipv4_name
    return f"{NODE_NAME_PREFIX}｜{protocol_name}｜IPv6 主用｜{transport}"


def patch_clash_rule_target(rule):
    if not isinstance(rule, str):
        return rule
    normalized = rule.strip()
    if normalized == f"IP-CIDR,{IPV4_FALLBACK_HOST}/32,DIRECT,no-resolve":
        return f"IP-CIDR,{IPV4_FALLBACK_HOST}/32," + TOP_GROUP_NAME + ",no-resolve"
    if normalized in DIRECT_LA_RULES:
        return normalized
    if normalized in DIRECT_V6_RULES:
        return normalized.rsplit(",", 1)[0] + "," + DIRECT_V6_NAME
    parts = rule.rsplit(",", 1)
    if len(parts) == 2 and parts[1].strip() == "Proxy":
        return parts[0] + "," + TOP_GROUP_NAME
    return rule


def patch_json_proxy_references(value):
    if isinstance(value, dict):
        return {
            key: patch_json_proxy_references(item)
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [patch_json_proxy_references(item) for item in value]
    if value == "proxy":
        return TOP_GROUP_NAME
    return value


def patch_clash(payload):
    config = yaml.safe_load(payload)
    if not isinstance(config, dict):
        raise ValueError("Clash subscription is not a YAML mapping")

    # Match authentication and resource domains before broad direct/GeoIP rules.
    protected_domains = (
        "openai.com", "chatgpt.com", "oaistatic.com", "oaiusercontent.com",
        "auth0.com",
    )
    quic_guard = "AND,((NETWORK,UDP),(DST-PORT,443),(OR,(" + ",".join(
        f"(DOMAIN-SUFFIX,{domain})" for domain in protected_domains
    ) + "))),REJECT"
    protected_rules = [quic_guard] + [
        f"DOMAIN-SUFFIX,{domain},{TOP_GROUP_NAME}"
        for domain in protected_domains
    ]
    rules = config.get("rules", [])
    if not isinstance(rules, list):
        raise ValueError("Clash rules is not a list")
    # Keep captured STUN/TURN and UDP on the proxy before broad regional direct rules.
    priority_rules = protected_rules + [WEBRTC_ROUTE, PUBLIC_UDP_ROUTE]
    config["rules"] = priority_rules + [
        rule for rule in rules
        if rule not in priority_rules and not (isinstance(rule, str) and any(
            rule.startswith(f"DOMAIN-SUFFIX,{domain},")
            for domain in protected_domains
        ))
    ]

    config["geo-auto-update"] = True
    config["geo-update-interval"] = 24
    profile = config.setdefault("profile", {})
    if not isinstance(profile, dict):
        raise ValueError("Clash profile is not a YAML mapping")
    profile["store-selected"] = True
    config["log-level"] = "warning"
    config["geox-url"] = {
        "geoip": "https://testingcf.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@release/geoip.dat",
        "geosite": "https://testingcf.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@release/geosite.dat",
        "mmdb": "https://testingcf.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@release/country.mmdb",
        "asn": "https://github.com/xishang0128/geoip/releases/download/latest/GeoLite2-ASN.mmdb",
    }

    proxies = config.get("proxies", [])
    if not isinstance(proxies, list):
        raise ValueError("Clash proxies is not a list")

    if not any(
        isinstance(proxy, dict) and proxy.get("name") == DIRECT_V6_NAME
        for proxy in proxies
    ):
        proxies.insert(
            0,
            {
                "name": DIRECT_V6_NAME,
                "type": "direct",
                "udp": True,
                "ip-version": "ipv6-prefer",
            },
        )

    for proxy in proxies:
        if not isinstance(proxy, dict):
            continue
        reality = proxy.get("reality-opts")
        if isinstance(reality, dict):
            reality["support-x25519mlkem768"] = True
        if "server" in proxy:
            proxy["server"] = canonical_ip(proxy["server"])
        if (
            proxy.get("type") in {"vless", "tuic"}
            and proxy.get("server") == IPV4_FALLBACK_HOST
        ):
            proxy["port"] = PUBLISHED_FALLBACK_PORT
        if proxy.get("type") == "tuic":
            proxy["udp-relay-mode"] = "native"
            proxy["heartbeat-interval"] = 10000
            proxy["congestion-controller"] = "bbr"
            proxy["alpn"] = ["h3"]

    sniffer = config.get("sniffer")
    if isinstance(sniffer, dict):
        sniff = sniffer.get("sniff")
        if isinstance(sniff, dict):
            for protocol in ("QUIC", "TLS"):
                options = sniff.get(protocol)
                if isinstance(options, dict) and isinstance(
                    options.get("ports"), list
                ):
                    options["ports"] = [
                        port
                        for port in options["ports"]
                        if int(port) != 8443
                    ]

    for protocol in ("vless", "tuic"):
        protocol_nodes = [
            proxy
            for proxy in proxies
            if isinstance(proxy, dict) and proxy.get("type") == protocol
        ]
        if not protocol_nodes:
            continue
        has_ipv4 = any(not is_ipv6_proxy(proxy) for proxy in protocol_nodes)
        if not has_ipv4:
            ipv6_nodes = [proxy for proxy in protocol_nodes if is_ipv6_proxy(proxy)]
            if len(ipv6_nodes) != 1:
                raise ValueError(
                    f"Expected one dual-stack {protocol} source node"
                )
            ipv4 = copy.deepcopy(ipv6_nodes[0])
            ipv4["name"] = ipv4_name(ipv4["name"])
            ipv4["server"] = IPV4_FALLBACK_HOST
            ipv4["port"] = PUBLISHED_FALLBACK_PORT
            proxies.append(ipv4)

    for proxy in proxies:
        if isinstance(proxy, dict) and proxy.get("type") in {"vless", "tuic"}:
            proxy["name"] = node_display_name(
                proxy["type"], is_ipv6_proxy(proxy)
            )

    by_protocol = {}
    for protocol in ("vless", "tuic"):
        nodes = [
            proxy
            for proxy in proxies
            if isinstance(proxy, dict) and proxy.get("type") == protocol
        ]
        nodes.sort(key=lambda proxy: 0 if is_ipv6_proxy(proxy) else 1)
        by_protocol[protocol] = nodes

    groups = []
    top_level = []
    if by_protocol["tuic"]:
        groups.append(
            protocol_group(GROUP_NAMES["tuic"], by_protocol["tuic"])
        )
        top_level.append(GROUP_NAMES["tuic"])
        top_level.extend(
            proxy["name"]
            for proxy in by_protocol["tuic"]
            if not is_ipv6_proxy(proxy)
        )
    if by_protocol["vless"]:
        groups.append(
            protocol_group(GROUP_NAMES["vless"], by_protocol["vless"])
        )
        top_level.append(GROUP_NAMES["vless"])
        top_level.extend(
            proxy["name"]
            for proxy in by_protocol["vless"]
            if not is_ipv6_proxy(proxy)
        )
    if not top_level:
        raise ValueError("No supported VLESS or TUIC nodes found")

    config["proxy-groups"] = [
        {
            "name": TOP_GROUP_NAME,
            "type": "select",
            "proxies": top_level,
        },
        *groups,
    ]
    rules = config.get("rules")
    if isinstance(rules, list):
        patched_rules = [patch_clash_rule_target(rule) for rule in rules]
        direct_index = next(
            (index for index, rule in enumerate(patched_rules)
             if isinstance(rule, str) and rule.startswith("MATCH,")),
            len(patched_rules),
        )
        for direct_rule in reversed(sorted(DIRECT_LA_RULES)):
            if direct_rule not in patched_rules:
                patched_rules.insert(direct_index, direct_rule)
        # Preserve first-match order while removing exact duplicates.
        unique_rules = list(dict.fromkeys(patched_rules))
        cn_rule = "DOMAIN-SUFFIX,cn," + DIRECT_V6_NAME
        redundant = {
            "DOMAIN-SUFFIX,edu.cn," + DIRECT_V6_NAME,
            "DOMAIN-SUFFIX,ac.cn," + DIRECT_V6_NAME,
        } if cn_rule in unique_rules else set()
        lan_rules = [f"IP-CIDR,{cidr},DIRECT,no-resolve" for cidr in LAN_BYPASS_CIDRS]
        lan_rules.extend(rule for rule in unique_rules if rule in LAN_DIRECT_RULES)
        lan_rules.extend(LOCAL_MULTICAST_AND_IPV6)
        config["rules"] = lan_rules + [
            rule for rule in unique_rules if rule not in redundant and rule not in lan_rules
        ]

    tun = config.setdefault("tun", {})
    if not isinstance(tun, dict):
        raise ValueError("Clash tun is not a YAML mapping")
    exclusions = tun.get("route-exclude-address", [])
    if not isinstance(exclusions, list):
        raise ValueError("Clash tun route-exclude-address is not a list")
    tun["route-exclude-address"] = list(dict.fromkeys([*exclusions, *LAN_BYPASS_CIDRS]))

    return yaml.safe_dump(
        config,
        allow_unicode=True,
        default_flow_style=False,
        sort_keys=False,
    ).encode()


def patch_json(payload):
    config = json.loads(payload)
    if not isinstance(config, dict):
        raise ValueError("JSON subscription is not an object")

    outbounds = config.get("outbounds", [])
    if not isinstance(outbounds, list):
        raise ValueError("JSON subscription outbounds is not a list")
    protocol_clones = []
    for protocol in ("vless", "tuic"):
        protocol_outbounds = [
            outbound
            for outbound in outbounds
            if isinstance(outbound, dict) and outbound.get("type") == protocol
        ]
        if not protocol_outbounds:
            continue
        has_ipv4 = any(
            canonical_ip(outbound.get("server")) == IPV4_FALLBACK_HOST
            for outbound in protocol_outbounds
        )
        if not has_ipv4:
            ipv6_outbounds = [
                outbound
                for outbound in protocol_outbounds
                if ":" in str(canonical_ip(outbound.get("server")))
            ]
            if len(ipv6_outbounds) != 1:
                raise ValueError(
                    f"Expected one dual-stack {protocol} JSON outbound"
                )
            ipv4 = copy.deepcopy(ipv6_outbounds[0])
            ipv4["tag"] = ipv4_name(ipv4["tag"])
            ipv4["server"] = IPV4_FALLBACK_HOST
            ipv4["server_port"] = PUBLISHED_FALLBACK_PORT
            protocol_clones.append(ipv4)

    outbounds.extend(protocol_clones)
    clone_tags = [outbound["tag"] for outbound in protocol_clones]
    tag_map = {}
    for outbound in outbounds:
        if (
            isinstance(outbound, dict)
            and outbound.get("type") in {"vless", "tuic"}
            and canonical_ip(outbound.get("server")) == IPV4_FALLBACK_HOST
        ):
            outbound["server"] = IPV4_FALLBACK_HOST
            outbound["server_port"] = PUBLISHED_FALLBACK_PORT
        if (
            isinstance(outbound, dict)
            and outbound.get("type") in {"vless", "tuic"}
        ):
            tag_map[outbound["tag"]] = node_display_name(
                outbound["type"],
                ":" in str(canonical_ip(outbound.get("server"))),
            )
        if (
            isinstance(outbound, dict)
            and outbound.get("type") in {"selector", "urltest"}
            and isinstance(outbound.get("outbounds"), list)
        ):
            for tag in clone_tags:
                if tag not in outbound["outbounds"]:
                    outbound["outbounds"].append(tag)

    for outbound in outbounds:
        if not isinstance(outbound, dict):
            continue
        if outbound.get("tag") in tag_map:
            outbound["tag"] = tag_map[outbound["tag"]]
        if (
            outbound.get("type") in {"selector", "urltest"}
            and isinstance(outbound.get("outbounds"), list)
        ):
            outbound["outbounds"] = [
                tag_map.get(tag, tag) for tag in outbound["outbounds"]
            ]

    config = patch_json_proxy_references(config)
    rules = config.get("route", {}).get("rules") if isinstance(config.get("route"), dict) else None
    if isinstance(rules, list):
        for direct_rule in reversed(sorted(DIRECT_LA_RULES)):
            rules.insert(0, {"ip_cidr": [direct_rule.split(",", 2)[1]], "action": "route", "outbound": "direct"})
    return json.dumps(config, ensure_ascii=False, separators=(",", ":")).encode()


def patch_raw(payload):
    decoded = base64.b64decode(payload, validate=True).decode()
    active_protocols = active_inbound_protocols()
    links = [
        line
        for line in decoded.splitlines()
        if line.strip()
        and (
            not line.startswith(("vless://", "tuic://"))
            or line.split(":", 1)[0] in active_protocols
        )
    ]
    clones = []
    for link in links:
        if not link.startswith(("vless://", "tuic://")):
            continue
        if f"@{IPV4_FALLBACK_HOST}:" in link:
            continue
        authority_start = link.find("@[")
        authority_end = link.find("]:443?", authority_start)
        if authority_start < 0 or authority_end < 0:
            continue
        ipv4 = (
            link[: authority_start + 1]
            + f"{IPV4_FALLBACK_HOST}:{PUBLISHED_FALLBACK_PORT}?"
            + link[authority_end + len("]:443?") :]
        )
        clones.append(ipv4)
    if not any(link.startswith(("vless://", "tuic://")) for link in links):
        raise ValueError("No supported VLESS or TUIC raw links found")
    renamed = []
    for link in links + clones:
        protocol = link.split(":", 1)[0]
        ipv6 = "@[" in link
        base, separator, _fragment = link.partition("#")
        if not separator:
            raise ValueError("Raw link is missing a display fragment")
        fragment = urllib.parse.quote(
            node_display_name(protocol, ipv6), safe=""
        )
        renamed.append(base + "#" + fragment)
    return base64.b64encode(("\n".join(renamed) + "\n").encode())


class DualStackServer(http.server.ThreadingHTTPServer):
    address_family = socket.AF_INET6
    request_queue_size = 128
    daemon_threads = True
    block_on_close = False

    def server_bind(self):
        self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        super().server_bind()

    def get_request(self):
        request, client_address = super().get_request()
        request.settimeout(5)
        try:
            tls_request = self.ssl_context.wrap_socket(
                request,
                server_side=True,
                do_handshake_on_connect=False,
            )
        except Exception:
            request.close()
            raise
        return tls_request, client_address

    def process_request_thread(self, request, client_address):
        try:
            request.do_handshake()
            request.settimeout(30)
            super().process_request_thread(request, client_address)
        except (ssl.SSLError, TimeoutError, OSError):
            self.shutdown_request(request)


class SubscriptionHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_HEAD(self):
        self.proxy_request(head_only=True)

    def do_GET(self):
        self.proxy_request(head_only=False)

    def proxy_request(self, head_only):
        target = urllib.parse.urlsplit(self.path)
        query = urllib.parse.parse_qsl(target.query, keep_blank_values=True)
        formats = [value for key, value in query if key == "format"]
        requested_format = formats[-1] if formats else "clash"

        if formats == ["raw"]:
            query = [(key, value) for key, value in query if key != "format"]
            is_clash = False
        elif formats:
            is_clash = formats[-1] == "clash"
        else:
            query.append(("format", "clash"))
            is_clash = True
        is_json = requested_format == "json"
        is_raw = requested_format == "raw"

        upstream_path = urllib.parse.urlunsplit(
            ("", "", target.path, urllib.parse.urlencode(query), "")
        )
        request = urllib.request.Request(
            UPSTREAM + upstream_path,
            method="HEAD" if head_only else "GET",
            headers={"User-Agent": self.headers.get("User-Agent", "s-ui-sub-proxy")},
        )

        try:
            with urllib.request.urlopen(request, timeout=15) as response:
                body = b"" if head_only else response.read()
                if is_clash and body:
                    body = patch_clash(body)
                elif is_json and body:
                    body = patch_json(body)
                elif is_raw and body:
                    body = patch_raw(body)

                self.send_response(response.status)
                for key, value in response.headers.items():
                    if key.lower() not in HOP_BY_HOP and key.lower() != "content-length":
                        if key.lower() == "subscription-userinfo":
                            value = subscription_userinfo_with_reset(value)
                        self.send_header(key, value)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                if body:
                    self.wfile.write(body)
        except (urllib.error.URLError, ValueError, yaml.YAMLError) as exc:
            message = b"Subscription upstream or conversion failed"
            self.send_response(502)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(message)))
            self.end_headers()
            if not head_only:
                self.wfile.write(message)

    def log_message(self, message, *args):
        print("%s - %s status=%s" % (self.address_string(), self.command, args[1] if len(args) > 1 else "-"), flush=True)


def main():
    server = DualStackServer((LISTEN_HOST, LISTEN_PORT), SubscriptionHandler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(CERT_FILE, KEY_FILE)
    server.ssl_context = context
    server.serve_forever()


if __name__ == "__main__":
    main()
