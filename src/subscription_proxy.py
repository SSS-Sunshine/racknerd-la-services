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
USLITE_UPSTREAM_BASE = os.environ.get(
    "BACKUP_UPSTREAM_BASE",
    os.environ.get("USLITE_UPSTREAM_BASE", ""),
).strip()
CERT_FILE = os.environ.get("CERT_FILE", "/etc/letsencrypt/live/example/fullchain.pem")
KEY_FILE = os.environ.get("KEY_FILE", "/etc/letsencrypt/live/example/privkey.pem")
SUI_DB_FILE = os.environ.get("SUI_DB_FILE", "/usr/local/s-ui/db/s-ui.db")

LA_IPV4_HOST = os.environ.get("SERVER_IPV4", "192.0.2.10").strip()
LA_IPV6_HOST = os.environ.get("SERVER_IPV6", "2001:db8::10").strip()
USLITE_IPV4_HOST = os.environ.get(
    "BACKUP_IPV4",
    os.environ.get("USLITE_IPV4_HOST", "198.51.100.10"),
).strip()
USLITE_IPV6_HOST = os.environ.get(
    "BACKUP_IPV6",
    os.environ.get("USLITE_IPV6_HOST", "2001:db8:1::1"),
).strip()
USLITE_IPV6_CIDR = os.environ.get(
    "BACKUP_IPV6_CIDR",
    os.environ.get("USLITE_IPV6_CIDR", "2001:db8:1::/64"),
).strip()
GEOX_MIRROR_BASE = os.environ.get(
    "GEOX_MIRROR_BASE",
    f"https://{USLITE_IPV4_HOST}:8443/geox",
).rstrip("/")
PUBLISHED_FALLBACK_PORT = int(os.environ.get("PROXY_PORT", "443"))

PRIVATE_DIRECT_DOMAINS = tuple(
    d.strip().lstrip("+.")
    for d in os.environ.get("PRIVATE_DIRECT_DOMAINS", "").split(",")
    if d.strip()
)
PRIVATE_DIRECT_CIDRS = tuple(
    c.strip()
    for c in os.environ.get("PRIVATE_DIRECT_CIDRS", "").split(",")
    if c.strip()
)

TOP_GROUP_NAME = os.environ.get("TOP_GROUP_NAME", "节点选择")
LA_REGION_NAME = os.environ.get("PRIMARY_REGION_NAME", "🇺🇸 洛杉矶主用")
USLITE_REGION_NAME = os.environ.get("BACKUP_REGION_NAME", "🇺🇸 洛杉矶备用")
DIRECT_DUAL_NAME = "国内直连"
DIRECT_V6_NAME = DIRECT_DUAL_NAME

DIRECT_SERVER_RULES = tuple(
    r for r in (
        f"IP-CIDR,{USLITE_IPV4_HOST}/32,DIRECT,no-resolve" if USLITE_IPV4_HOST else "",
        f"IP-CIDR6,{USLITE_IPV6_CIDR},DIRECT,no-resolve" if USLITE_IPV6_CIDR else "",
    ) if r
)
PROXY_SERVER_RULES = tuple(
    r for r in (
        f"IP-CIDR,{LA_IPV4_HOST}/32,{TOP_GROUP_NAME},no-resolve" if LA_IPV4_HOST else "",
        f"IP-CIDR6,{LA_IPV6_HOST}/128,{TOP_GROUP_NAME},no-resolve" if LA_IPV6_HOST else "",
    ) if r
)
DIRECT_LA_RULES = set()
DIRECT_V6_RULES = {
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
# Upstream s-ui rules to strip so overseas trackers/Edge/Bing (e.g. bat.bing.com) never leak out DIRECT-V6
STRIP_DIRECT_DOMAINS = (
    "bing.com",
    "bing.net",
    "bing123.com",
    "msedge.net",
    "msn.com",
)
STRIP_FAKE_IP_FILTER = {
    "+.bing.com",
    "+.bing.net",
    "+.bing123.com",
    "+.msedge.net",
    "+.msn.com",
    "+.qq.com",
}
AI_AND_PROTECTED_DOMAINS = (
    "openai.com",
    "chatgpt.com",
    "oaistatic.com",
    "oaiusercontent.com",
    "auth0.com",
    "anthropic.com",
    "claude.ai",
    "claude.com",
    "claudeusercontent.com",
    "statsigapi.net",
    "gemini.google.com",
    "aistudio.google.com",
    "generativelanguage.googleapis.com",
    "challenges.cloudflare.com",
    "cloudflare.com",
    "perplexity.ai",
    "x.ai",
    "grok.com",
    "cursor.com",
    "cursor.sh",
)
LEAK_TEST_DOMAINS = (
    "browserleaks.com",
    "dnsleaktest.com",
    "ipinfo.io",
    "ipify.org",
    "ipleak.net",
    "whoer.net",
    "ipok.io",
    "icanhazip.com",
    "ippure.com",
)
# Academic platforms blocked or severely throttled in Mainland China:
# MUST sit above GEOSITE,category-scholar-!cn so they always stay on 节点选择!
ACADEMIC_PROXY_ONLY_DOMAINS = (
    "sci-hub.se",
    "sci-hub.ee",
    "sci-hub.st",
    "sci-hub.ru",
    "sci-hub.wf",
    "sci-hub.box",
    "sci-hub.it.nf",
    "sci-hub.mksa.top",
    "sci.hubg.org",
    "z-lib.org",
    "z-lib.fm",
    "z-lib.gd",
    "z-lib.gl",
    "z-library.sk",
    "z-library.se",
    "zlib.life",
    "zlibcdn.com",
    "zlibcdn2.com",
    "singlelogin.re",
    "singlelogin.se",
    "singlelogin.rs",
    "singlelogin.site",
    "singlelogin.me",
    "singlelogin.app",
    "1lib.domains",
    "1lib.education",
    "1lib.eu",
    "1lib.limited",
    "1lib.pl",
    "1lib.sk",
    "1lib.to",
    "1lib.cloud",
    "1lib.cz",
    "1lib.tw",
    "2lib.org",
    "3lib.net",
    "b-ok.org",
    "b-ok.cc",
    "b-ok.asia",
    "b-ok.global",
    "b-ok.africa",
    "booksc.org",
    "booksc.eu",
    "booksc.me",
    "booksc.xyz",
    "book4you.org",
    "libgen.is",
    "libgen.rs",
    "libgen.st",
    "libgen.li",
    "libgen.gs",
    "annas-archive.org",
    "annas-archive.se",
    "annas-archive.li",
    "researchgate.net",
    "semanticscholar.org",
    "zenodo.org",
    "huggingface.co",
    "hf.co",
    "paperswithcode.com",
    "academia.edu",
)
# Major AI / CV / NLP / Robotics / Medical / Systems conferences, proceedings, and submission portals
# supplementing GEOSITE,category-scholar-!cn & GEOSITE,category-scholar-cn (all routed via 📚 学术直连)
ACADEMIC_EXTRA_DOMAINS = (
    # Top CS / AI / CV / ML / NLP / Robotics / Medical conferences
    "thecvf.com",
    "ecva.net",
    "neurips.cc",
    "nips.cc",
    "icml.cc",
    "iclr.cc",
    "aaai.org",
    "ijcai.org",
    "aclanthology.org",
    "mlr.press",
    "corl.org",
    "robot-learning.org",
    "roboticsproceedings.org",
    "miccai.org",
    "kdd.org",
    "thewebconf.org",
    "siggraph.org",
    "ieee-icra.org",
    "ieee-iros.org",
    # Submission portals, peer-review systems, indexes & medical supplements
    "papercept.net",
    "easychair.org",
    "cmt3.research.microsoft.com",
    "editorialmanager.com",
    "ariessys.com",
    "manuscriptcentral.com",
    "scholarone.com",
    "dblp.org",
    "orcid.org",
    "crossref.org",
    "clinicaltrials.gov",
    "nih.gov",
    "aip.org",
    "thelancet.com",
)
# Core publishers for sing-box JSON (which has no local geosite.dat category-scholar-!cn rule)
ACADEMIC_CORE_PUBLISHERS_FOR_JSON = (
    "thelancet.com",
    "sciencedirect.com",
    "elsevier.com",
    "els-cdn.com",
    "sciencedirectassets.com",
    "cell.com",
    "nature.com",
    "springer.com",
    "springerlink.com",
    "springernature.com",
    "biomedcentral.com",
    "ieee.org",
    "ieee-ras.org",
    "acm.org",
    "wiley.com",
    "science.org",
    "sciencemag.org",
    "tandfonline.com",
    "sagepub.com",
    "oup.com",
    "cambridge.org",
    "rsc.org",
    "acs.org",
    "aps.org",
    "iop.org",
    "optica.org",
    "osapublishing.org",
    "spiedigitallibrary.org",
    "siam.org",
    "annualreviews.org",
    "plos.org",
    "mdpi.com",
    "frontiersin.org",
    "bmj.com",
    "jamanetwork.com",
    "nejm.org",
    "pnas.org",
    "jstor.org",
    "webofscience.com",
    "clarivate.com",
    "scopus.com",
    "engineeringvillage.com",
    "arxiv.org",
    "biorxiv.org",
    "medrxiv.org",
    "openreview.net",
    "jmlr.org",
    "aclweb.org",
    "usenix.org",
    "hotcrp.com",
    "doi.org",
    "cochranelibrary.com",
    "cnki.net",
)
DOMESTIC_DNS_DIRECT_RULES = (
    "IP-CIDR,223.5.5.5/32,DIRECT,no-resolve",
    "IP-CIDR,223.6.6.6/32,DIRECT,no-resolve",
    "IP-CIDR,119.29.29.29/32,DIRECT,no-resolve",
    "IP-CIDR,114.114.114.114/32,DIRECT,no-resolve",
    "DOMAIN,dns.alidns.com,DIRECT",
    "DOMAIN,doh.pub,DIRECT",
    "DOMAIN,dns.pub,DIRECT",
)
DOMESTIC_IM_PROCESS_RULES = (
    "PROCESS-NAME,WeChat.exe,DIRECT",
    "PROCESS-NAME,Weixin.exe,DIRECT",
    "PROCESS-NAME,WeChatPlayer.exe,DIRECT",
    "PROCESS-NAME,QQ.exe,DIRECT",
    "PROCESS-NAME,QQNT.exe,DIRECT",
    "PROCESS-NAME,TIM.exe,DIRECT",
)
DOMESTIC_DIRECT_DOMAINS = (
    "qq.com",
    "qpic.cn",
    "qlogo.cn",
    "gtimg.com",
    "gtimg.cn",
    "weixin.com",
    "wechat.com",
    "weixinbridge.com",
    "servicewechat.com",
    "tencent.com",
    "tenpay.com",
    "myqcloud.com",
    "qcloud.com",
    "qcloudcdn.com",
    "xiaohongshu.com",
    "xhscdn.com",
    "bilibili.com",
    "hdslb.com",
    "bilivideo.com",
    "douyin.com",
    "douyincdns.com",
    "toutiao.com",
    "bytedance.com",
    "zhihu.com",
    "bootcdn.net",
    "163.com",
    "126.net",
    "netease.com",
)
DOMESTIC_FAKE_IP_FILTER = (
    "localhost.ptlogin2.qq.com",
    "localhost.work.weixin.qq.com",
    "localhost.weixin.qq.com",
    "+.weixin.qq.com",
    "+.qpic.cn",
    "+.qlogo.cn",
    "+.gtimg.com",
    "+.gtimg.cn",
    "+.weixin.com",
    "+.wechat.com",
    "+.weixinbridge.com",
    "+.servicewechat.com",
    "dns.alidns.com",
    "doh.pub",
    "dns.pub",
    # NTP time sync (prevents Windows/Mac clock drift)
    "*.ntp.org.cn",
    "*.time.edu.cn",
    "ntp.aliyun.com",
    "time1.cloud.tencent.com",
    "time.ustc.edu.cn",
    "time.windows.com",
    "time.apple.com",
    "time.nist.gov",
    "ntp.ubuntu.com",
    # Domestic music copyright checks
    "music.163.com",
    "*.music.163.com",
    "y.qq.com",
    "*.y.qq.com",
    # Domestic stock & trading terminals (real broker IPs for latency test & order safety)
    "+.10jqka.com.cn",
    "+.10jqka.com",
    "+.hexin.cn",
    "+.123ths.com",
    "+.ths123.com",
    "+.thsi.cn",
    "+.iwencai.com",
    "+.compass.cn",
    "+.tdx.com.cn",
    "+.eastmoney.com",
    "+.dfcfw.com",
)
STOCK_DIRECT_PROCESSES = (
    # 同花顺 / 同花顺远航版
    "hexin.exe",
    "happExe.exe",
    "xiadan.exe",
    "xiadan-plus.exe",
    "HxExternal.exe",
    "hxdaemonprocess.exe",
    "hxperformance.exe",
    "Lumi.exe",
    "CefSharp.HxBrowserSubprocess.exe",
    # 通达信
    "TdxW.exe",
    "tdxw.exe",
    "tdxcef.exe",
    # 指南针全赢系统
    "WavMain.exe",
    "ZnzBrowser.exe",
    "IMMainV2.exe",
    # 东方财富 / 大智慧 / QMT 常见行情交易终端
    "mainfree.exe",
    "EMStock.exe",
    "EastMoney.exe",
    "dzh2.exe",
    "dzh.exe",
    "XtItClient.exe",
    "XtMiniQmt.exe",
)
STOCK_DIRECT_PATH_REGEXES = (
    r"PROCESS-PATH-REGEX,(?i)^[A-Z]:[\\/]同花顺远航版[\\/]",
    r"PROCESS-PATH-REGEX,(?i)^[A-Z]:[\\/]new_tdx64[\\/]",
    r"PROCESS-PATH-REGEX,(?i)^[A-Z]:[\\/]Compass[\\/]",
)
STOCK_DIRECT_DOMAINS = (
    "10jqka.com.cn",
    "hexin.cn",
    "123ths.com",
    "thsi.cn",
    "iwencai.com",
    "tdx.com.cn",
    "compass.cn",
    "eastmoney.com",
    "dfcfw.com",
    "1234567.com.cn",
    "emsec.com",
    "gw.com.cn",
    "dzh.com.cn",
    "xueqiu.com",
    "cninfo.com.cn",
    "sse.com.cn",
    "szse.cn",
    "bse.cn",
    "citics.com",
    "gtja.com",
    "cmschina.com",
    "htsc.com.cn",
    "gf.com.cn",
    "guosen.com.cn",
    "chinastock.com.cn",
    "csc108.com",
    "cicc.com.cn",
    "zszq.com",
    "cjsc.com",
    "foundersc.com",
    "orientsec.com.cn",
)
GOOGLE_CN_PROXY_DOMAINS = (
    "services.googleapis.cn",
    "xn--ngstr-lra8j.com",
    "googleapis.cn",
)
GAME_DOWNLOAD_EXTRA_DOMAINS = (
    "steamcontent.com",
    "dl.steam.clngaa.com",
    "dl.steam.ksyna.com",
    "steampipe.steamcontent.tnkjmec.com",
    "steampowered.com.8686c.com",
    "steamstatic.com.8686c.com",
    "wmsjsteam.com",
    "steamchina.com",
)
SNIFFER_SKIP_DOMAINS = (
    "+.apple.com",
    "+.push.apple.com",
    "Mijia Cloud",
    "dlg.io.mi.com",
    "+.oray.com",
    "+.sunlogin.net",
)
REMOTE_DOH_DNS = [
    "https://1.1.1.1/dns-query",
    "https://8.8.8.8/dns-query",
]
DOMESTIC_DOH_DNS = [
    "https://223.5.5.5/dns-query",
    "119.29.29.29",
    "223.5.5.5",
]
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


def ipv4_name(name):
    if "IPv6" in name:
        return name.replace("IPv6", "IPv4")
    return name + "-IPv4"


def node_internal_name(region, protocol, ipv6):
    prefix = "主用" if region == "la" else "备用"
    proto = "TUIC" if protocol == "tuic" else "VLESS"
    fam = "v6" if ipv6 else "v4"
    return f"{prefix}-{proto}-{fam}"


def hidden_region_fallback_group(name, proxies):
    return {
        "name": name,
        "type": "fallback",
        "hidden": True,
        "proxies": [proxy["name"] for proxy in proxies],
        "url": "https://www.gstatic.com/generate_204",
        "interval": 60,
        "timeout": 3000,
        "lazy": False,
    }


def normalize_clash_region_proxies(raw_proxies, region, ipv4_fallback_host):
    proxies = [
        copy.deepcopy(p)
        for p in raw_proxies
        if isinstance(p, dict) and p.get("type") in {"vless", "tuic"}
    ]
    for proxy in proxies:
        reality = proxy.get("reality-opts")
        if isinstance(reality, dict):
            reality["support-x25519mlkem768"] = True
        if "server" in proxy:
            proxy["server"] = canonical_ip(proxy["server"])
        if proxy.get("server") == ipv4_fallback_host:
            proxy["port"] = PUBLISHED_FALLBACK_PORT
        if proxy.get("type") == "tuic":
            proxy["udp-relay-mode"] = "native"
            proxy["heartbeat-interval"] = 10000
            proxy["congestion-controller"] = "bbr"
            proxy["alpn"] = ["h3"]

    for protocol in ("vless", "tuic"):
        protocol_nodes = [p for p in proxies if p.get("type") == protocol]
        if not protocol_nodes:
            continue
        has_ipv4 = any(not is_ipv6_proxy(p) for p in protocol_nodes)
        if not has_ipv4:
            ipv6_nodes = [p for p in protocol_nodes if is_ipv6_proxy(p)]
            if len(ipv6_nodes) == 1:
                ipv4 = copy.deepcopy(ipv6_nodes[0])
                ipv4["name"] = ipv4_name(ipv4["name"])
                ipv4["server"] = ipv4_fallback_host
                ipv4["port"] = PUBLISHED_FALLBACK_PORT
                proxies.append(ipv4)

    for proxy in proxies:
        proxy["name"] = node_internal_name(region, proxy["type"], is_ipv6_proxy(proxy))

    # Auto priority inside each region: TUIC IPv6 -> TUIC IPv4 -> VLESS IPv6 -> VLESS IPv4
    ordered = []
    for protocol in ("tuic", "vless"):
        nodes = [p for p in proxies if p.get("type") == protocol]
        nodes.sort(key=lambda p: 0 if is_ipv6_proxy(p) else 1)
        ordered.extend(nodes)
    return ordered


def patch_clash_rule_target(rule):
    if not isinstance(rule, str):
        return rule
    normalized = rule.strip()
    if normalized == f"IP-CIDR,{LA_IPV4_HOST}/32,DIRECT,no-resolve":
        return f"IP-CIDR,{LA_IPV4_HOST}/32," + TOP_GROUP_NAME + ",no-resolve"
    if normalized in DIRECT_LA_RULES:
        return normalized
    if normalized == "GEOIP,CN,DIRECT" or normalized == "GEOIP,CN," + DIRECT_V6_NAME:
        return "GEOIP,CN," + DIRECT_V6_NAME + ",no-resolve"
    if normalized in DIRECT_V6_RULES:
        return normalized.rsplit(",", 1)[0] + "," + DIRECT_V6_NAME
    parts = rule.rsplit(",", 1)
    if len(parts) == 2 and parts[1].strip() in {"Proxy", "美国洛杉矶", "节点选择"}:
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


LAN_BYPASS_CIDRS = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16")
LAN_DIRECT_RULES = {
    "DOMAIN-SUFFIX,local,DIRECT",
    "DOMAIN-SUFFIX,lan,DIRECT",
    "IP-CIDR,127.0.0.0/8,DIRECT,no-resolve",
    "IP-CIDR,100.64.0.0/10,DIRECT,no-resolve",
}
BROWSER_AND_AI_PROCESSES = (
    "chrome.exe",
    "msedge.exe",
    "msedgewebview2.exe",
    "firefox.exe",
    "brave.exe",
    "opera.exe",
    "vivaldi.exe",
    "arc.exe",
    "chromium.exe",
    "Claude.exe",
    "Cursor.exe",
    "ChatGPT.exe",
    "Google Chrome",
    "Microsoft Edge",
    "Firefox",
    "Brave Browser",
    "Safari",
    "Arc",
    "Claude",
    "Cursor",
)
_BROWSER_PROCESS_OR = "OR,(" + ",".join(
    f"(PROCESS-NAME,{proc})" for proc in BROWSER_AND_AI_PROCESSES
) + ")"
WEBRTC_ROUTE = (
    r"OR,((DOMAIN-REGEX,(^|\.)(stun|turn)[0-9]*[.-]),"
    "(DST-PORT,3478-3481),(DST-PORT,5349),(DST-PORT,19302-19309)),"
    + TOP_GROUP_NAME
)
BROWSER_DOMESTIC_DOH_REJECT = (
    "AND,((OR,((DST-PORT,443),(DST-PORT,853))),"
    "(OR,((DOMAIN,dns.alidns.com),(DOMAIN,doh.pub),(DOMAIN,dns.pub),"
    "(IP-CIDR,223.5.5.5/32,no-resolve),(IP-CIDR,223.6.6.6/32,no-resolve),"
    "(IP-CIDR,119.29.29.29/32,no-resolve),(IP-CIDR,1.12.12.12/32,no-resolve),"
    "(IP-CIDR,120.53.53.53/32,no-resolve))),"
    f"({_BROWSER_PROCESS_OR})),REJECT"
)
GLOBAL_BROWSER_QUIC_REJECT = (
    f"AND,((NETWORK,UDP),(DST-PORT,443),({_BROWSER_PROCESS_OR})),REJECT"
)
BROWSER_WEBRTC_UDP_ROUTE = (
    "AND,((NETWORK,UDP),(NOT,((DST-PORT,443))),(NOT,((DST-PORT,53))),"
    f"({_BROWSER_PROCESS_OR})),"
    + TOP_GROUP_NAME
)
GLOBAL_OVERSEAS_QUIC_REJECT = "AND,((NETWORK,UDP),(DST-PORT,443)),REJECT"
STUN_DOMAINS = (
    "stun.chat.bilibili.com",
    "stun.qq.com",
    "stun.hitv.com",
    "stun.miwifi.com",
    "stun.cloudflare.com",
    "stun.l.google.com",
)
PUBLIC_UDP_ROUTE = f"NETWORK,UDP,{TOP_GROUP_NAME}"
KK_DIRECT_RULES = (
    "DOMAIN-SUFFIX,kkdzpt.com,DIRECT",
    "DOMAIN-SUFFIX,reckfeng.com,DIRECT",
    r"PROCESS-PATH-REGEX,(?i)^C:[\\/]Program Files \(x86\)[\\/]kkduizhan[\\/],DIRECT",
)
LOCAL_MULTICAST_AND_IPV6 = (
    "IP-CIDR,224.0.0.0/4,DIRECT,no-resolve",
    "IP-CIDR,255.255.255.255/32,DIRECT,no-resolve",
    "IP-CIDR6,::1/128,DIRECT,no-resolve",
    "IP-CIDR6,fe80::/10,DIRECT,no-resolve",
    "IP-CIDR6,ff00::/8,DIRECT,no-resolve",
)
def _cidr_rule_prefix(cidr):
    return "IP-CIDR6" if ":" in cidr else "IP-CIDR"


RUSTDESK_FAKE_IP_FILTER = tuple(f"+.{d}" for d in PRIVATE_DIRECT_DOMAINS)
RUSTDESK_TUN_EXCLUDES = PRIVATE_DIRECT_CIDRS
RUSTDESK_PROCESS_NAMES = (
    "RustDesk.exe",
    "rustdesk.exe",
    "rustdesk",
)
RUSTDESK_DIRECT_RULES = (
    *(f"DOMAIN-SUFFIX,{d},DIRECT" for d in PRIVATE_DIRECT_DOMAINS),
    "PROCESS-NAME,RustDesk.exe,DIRECT",
    "PROCESS-NAME,rustdesk.exe,DIRECT",
    "PROCESS-NAME,rustdesk,DIRECT",
    *(f"{_cidr_rule_prefix(c)},{c},DIRECT,no-resolve" for c in PRIVATE_DIRECT_CIDRS),
    "DST-PORT,22115,DIRECT",
    "DST-PORT,22116,DIRECT",
    "DST-PORT,22117,DIRECT",
    "DST-PORT,21118,DIRECT",
    "DST-PORT,21128,DIRECT",
)


def apply_dns_and_ipv6_leak_hardening(config):
    # Force strict dual-stack TUN capture so ISP IPv6 and CLI tools (e.g. Claude Code)
    # never bypass the proxy; users still reach pure-IPv6 sites via our dual-stack LA nodes.
    config["ipv6"] = True
    config["tcp-concurrent"] = True
    config["keep-alive-idle"] = 15
    config["keep-alive-interval"] = 15
    tun = config.setdefault("tun", {})
    if not isinstance(tun, dict):
        raise ValueError("Clash tun is not a YAML mapping")
    tun["enable"] = True
    tun["stack"] = "mixed"
    tun["auto-route"] = True
    tun["auto-detect-interface"] = True
    tun["strict-route"] = True
    tun["endpoint-independent-nat"] = True
    tun["dns-hijack"] = ["any:53", "tcp://any:53"]

    dns = config.setdefault("dns", {})
    if not isinstance(dns, dict):
        raise ValueError("Clash dns is not a YAML mapping")
    dns["enable"] = True
    dns["ipv6"] = True
    dns["enhanced-mode"] = "fake-ip"
    dns["fake-ip-range"] = "198.18.0.1/16"
    dns["fake-ip-range6"] = "fdfe:dcba:9876::1/64"
    # Critical fix: previously nameserver pointed to AliDNS (IPv4+IPv6) with respect-rules=false,
    # leaking foreign/AI DNS queries directly to domestic resolvers.
    dns["respect-rules"] = True
    dns["prefer-h3"] = False
    dns["use-hosts"] = False
    dns["use-system-hosts"] = False
    dns["default-nameserver"] = ["223.5.5.5", "223.6.6.6", "119.29.29.29"]
    dns["proxy-server-nameserver"] = ["223.5.5.5", "119.29.29.29"]
    dns["direct-nameserver"] = list(DOMESTIC_DOH_DNS)
    dns["nameserver"] = list(REMOTE_DOH_DNS)
    dns["fallback"] = []

    policy = {}
    for key in (
        "geosite:private",
        "geosite:cn",
        "geosite:aliyun",
        "geosite:apple-cn",
        "geosite:microsoft@cn",
        "+.cn",
        "+.aliyun.com",
        "+.aliyuncs.com",
        "+.alibabacloud.com",
        "+.kkdzpt.com",
        "+.reckfeng.com",
        *(f"+.{d}" for d in PRIVATE_DIRECT_DOMAINS),
        "dns.alidns.com",
        "doh.pub",
        "dns.pub",
        *(f"+.{d}" for d in DOMESTIC_DIRECT_DOMAINS),
        *(f"+.{d}" for d in STOCK_DIRECT_DOMAINS),
    ):
        policy[key] = list(DOMESTIC_DOH_DNS)
    for domain in (*AI_AND_PROTECTED_DOMAINS, *LEAK_TEST_DOMAINS, *GOOGLE_CN_PROXY_DOMAINS):
        policy[f"+.{domain}"] = list(REMOTE_DOH_DNS)
    policy["geosite:category-ai-!cn"] = list(REMOTE_DOH_DNS)
    policy["geosite:telegram"] = list(REMOTE_DOH_DNS)
    for stun_host in STUN_DOMAINS:
        policy[stun_host] = list(REMOTE_DOH_DNS)
    dns["nameserver-policy"] = policy


def build_clash_rule_providers_and_rules():
    protected_domains = (*AI_AND_PROTECTED_DOMAINS, *LEAK_TEST_DOMAINS)
    aliyun_domains = (
        "aliyun.com",
        "aliyuncs.com",
        "alibabacloud.com",
        "aliyun-inc.com",
        "alibabadns.com",
        "alidns.com",
        "aliyundrive.com",
        "alicdn.com",
    )
    rule_providers = {
        "局域网与本地": {
            "type": "inline",
            "behavior": "classical",
            "payload": [
                *(f"IP-CIDR,{cidr},no-resolve" for cidr in LAN_BYPASS_CIDRS),
                "DOMAIN-SUFFIX,local",
                "DOMAIN-SUFFIX,lan",
                "IP-CIDR,127.0.0.0/8,no-resolve",
                "IP-CIDR,100.64.0.0/10,no-resolve",
                "IP-CIDR,224.0.0.0/4,no-resolve",
                "IP-CIDR,255.255.255.255/32,no-resolve",
                "IP-CIDR6,::1/128,no-resolve",
                "IP-CIDR6,fe80::/10,no-resolve",
                "IP-CIDR6,ff00::/8,no-resolve",
            ],
        },
        "国内DNS与DoH": {
            "type": "inline",
            "behavior": "classical",
            "payload": [
                "IP-CIDR,223.5.5.5/32,no-resolve",
                "IP-CIDR,223.6.6.6/32,no-resolve",
                "IP-CIDR,119.29.29.29/32,no-resolve",
                "IP-CIDR,114.114.114.114/32,no-resolve",
                "IP-CIDR,1.12.12.12/32,no-resolve",
                "IP-CIDR,120.53.53.53/32,no-resolve",
                "DOMAIN,dns.alidns.com",
                "DOMAIN,doh.pub",
                "DOMAIN,dns.pub",
            ],
        },
        "自建远程桌面直连": {
            "type": "inline",
            "behavior": "classical",
            "payload": [
                *(f"DOMAIN-SUFFIX,{d}" for d in PRIVATE_DIRECT_DOMAINS),
                *(f"PROCESS-NAME,{p}" for p in RUSTDESK_PROCESS_NAMES),
                *(f"{_cidr_rule_prefix(c)},{c},no-resolve" for c in PRIVATE_DIRECT_CIDRS),
                "DST-PORT,22115",
                "DST-PORT,22116",
                "DST-PORT,22117",
                "DST-PORT,21118",
                "DST-PORT,21128",
            ],
        },
        "AI与防漏站点": {
            "type": "inline",
            "behavior": "domain",
            "payload": [f"+.{d}" for d in (*protected_domains, *GOOGLE_CN_PROXY_DOMAINS)],
        },
        "游戏下载直连": {
            "type": "inline",
            "behavior": "domain",
            "payload": [f"+.{d}" for d in GAME_DOWNLOAD_EXTRA_DOMAINS],
        },
        "海外DoH节点": {
            "type": "inline",
            "behavior": "classical",
            "payload": [
                "IP-CIDR,1.1.1.1/32,no-resolve",
                "IP-CIDR,8.8.8.8/32,no-resolve",
            ],
        },
        "Telegram": {
            "type": "inline",
            "behavior": "classical",
            "payload": [
                "IP-CIDR,91.105.192.0/23,no-resolve",
                "IP-CIDR,91.108.4.0/22,no-resolve",
                "IP-CIDR,91.108.8.0/21,no-resolve",
                "IP-CIDR,91.108.16.0/21,no-resolve",
                "IP-CIDR,91.108.56.0/22,no-resolve",
                "IP-CIDR,95.161.64.0/20,no-resolve",
                "IP-CIDR,149.154.160.0/20,no-resolve",
                "IP-CIDR,185.76.151.0/24,no-resolve",
                "IP-CIDR6,2001:67c:4e8::/48,no-resolve",
                "IP-CIDR6,2001:b28:f23c::/47,no-resolve",
                "IP-CIDR6,2001:b28:f23f::/48,no-resolve",
                "IP-CIDR6,2a0a:f280::/32,no-resolve",
            ],
        },
        "国内IM与游戏直连": {
            "type": "inline",
            "behavior": "classical",
            "payload": [
                "PROCESS-NAME,WeChat.exe",
                "PROCESS-NAME,Weixin.exe",
                "PROCESS-NAME,WeChatPlayer.exe",
                "PROCESS-NAME,QQ.exe",
                "PROCESS-NAME,QQNT.exe",
                "PROCESS-NAME,TIM.exe",
                "DOMAIN-SUFFIX,kkdzpt.com",
                "DOMAIN-SUFFIX,reckfeng.com",
                r"PROCESS-PATH-REGEX,(?i)^C:[\\/]Program Files \(x86\)[\\/]kkduizhan[\\/]",
            ],
        },
        "国内股票与券商直连": {
            "type": "inline",
            "behavior": "classical",
            "payload": [
                *STOCK_DIRECT_PATH_REGEXES,
                *(f"PROCESS-NAME,{p}" for p in STOCK_DIRECT_PROCESSES),
                *(f"DOMAIN-SUFFIX,{d}" for d in STOCK_DIRECT_DOMAINS),
            ],
        },
        "浏览器与AI进程": {
            "type": "inline",
            "behavior": "classical",
            "payload": [f"PROCESS-NAME,{proc}" for proc in BROWSER_AND_AI_PROCESSES],
        },
        "WebRTC与STUN防漏": {
            "type": "inline",
            "behavior": "classical",
            "payload": [
                r"DOMAIN-REGEX,(^|\.)(stun|turn)[0-9]*[.-]",
                "DST-PORT,3478-3481",
                "DST-PORT,5349",
                "DST-PORT,19302-19309",
            ],
        },
        "被墙学术工具": {
            "type": "inline",
            "behavior": "domain",
            "payload": [f"+.{d}" for d in ACADEMIC_PROXY_ONLY_DOMAINS],
        },
        "学术顶会与投稿系统": {
            "type": "inline",
            "behavior": "domain",
            "payload": [f"+.{d}" for d in ACADEMIC_EXTRA_DOMAINS],
        },
        "国内高频网站": {
            "type": "inline",
            "behavior": "domain",
            "payload": list(dict.fromkeys([f"+.{d}" for d in (*DOMESTIC_DIRECT_DOMAINS, *aliyun_domains)])),
        },
        "备用节点直连": {
            "type": "inline",
            "behavior": "classical",
            "payload": [
                f"IP-CIDR,{USLITE_IPV4_HOST}/32,no-resolve",
                f"IP-CIDR6,{USLITE_IPV6_CIDR},no-resolve",
            ],
        },
        "主用节点代理": {
            "type": "inline",
            "behavior": "classical",
            "payload": [
                *( [f"IP-CIDR,{LA_IPV4_HOST}/32,no-resolve"] if LA_IPV4_HOST else [] ),
                *( [f"IP-CIDR6,{LA_IPV6_HOST}/128,no-resolve"] if LA_IPV6_HOST else [] ),
            ],
        },
    }
    rules = [
        # 1. 本地、局域网与私网直连（含路由器/校园认证/本地回调）
        "RULE-SET,局域网与本地,DIRECT",
        "GEOSITE,private,DIRECT",
        "GEOIP,private,DIRECT,no-resolve",
        # 2. 禁止浏览器偷走国内 DoH/DoT（Mihomo 自身国内 DNS 不受影响）
        "AND,((OR,((DST-PORT,443),(DST-PORT,853))),(RULE-SET,国内DNS与DoH),(RULE-SET,浏览器与AI进程)),REJECT",
        "RULE-SET,国内DNS与DoH,DIRECT",
        # 3. 自建远程桌面与私有直连
        "RULE-SET,自建远程桌面直连,DIRECT",
        # 4. 高危 AI（含 242 条每日自动更新海外 AI 库）与防漏检测站点（禁 QUIC + 强走代理）
        "AND,((NETWORK,UDP),(DST-PORT,443),(RULE-SET,AI与防漏站点)),REJECT",
        "AND,((NETWORK,UDP),(DST-PORT,443),(GEOSITE,category-ai-!cn)),REJECT",
        f"RULE-SET,AI与防漏站点,{TOP_GROUP_NAME}",
        f"GEOSITE,category-ai-!cn,{TOP_GROUP_NAME}",
        "AND,((NETWORK,UDP),(DST-PORT,443),(RULE-SET,海外DoH节点)),REJECT",
        f"RULE-SET,海外DoH节点,{TOP_GROUP_NAME}",
        # 5. 微信 / QQ / KK 与国内股票行情/下单软件原生直连（防券商风控与 Fake-IP 测速异常）
        "RULE-SET,国内IM与游戏直连,DIRECT",
        "RULE-SET,国内股票与券商直连,DIRECT",
        # 6. 全局浏览器 QUIC 拦截 & WebRTC 防漏（位于一切国内/学术/广告域名规则之上）
        "AND,((NETWORK,UDP),(DST-PORT,443),(RULE-SET,浏览器与AI进程)),REJECT",
        f"RULE-SET,WebRTC与STUN防漏,{TOP_GROUP_NAME}",
        f"AND,((NETWORK,UDP),(NOT,((DST-PORT,443))),(NOT,((DST-PORT,53))),(RULE-SET,浏览器与AI进程)),{TOP_GROUP_NAME}",
        # 7. 规则层轻量去广告（位于 AI/微信/QQ/RustDesk 之后，防误伤核心业务）
        "GEOSITE,category-ads-all,REJECT",
        # 8. Telegram 专属直通（域名 + 裸 IP 段）
        f"GEOSITE,telegram,{TOP_GROUP_NAME}",
        f"RULE-SET,Telegram,{TOP_GROUP_NAME}",
        # 9. 被墙学术工具强制走代理（Google Scholar / Sci-Hub / Z-Lib / HF 等）
        f"GEOSITE,google-scholar,{TOP_GROUP_NAME}",
        f"RULE-SET,被墙学术工具,{TOP_GROUP_NAME}",
        # 10. 学术期刊与顶会默认直连（双栈自适应：无 v6 走国内 v4 直连，有 v6 双栈直连）
        f"RULE-SET,学术顶会与投稿系统,{DIRECT_DUAL_NAME}",
        f"GEOSITE,category-scholar-!cn,{DIRECT_DUAL_NAME}",
        f"GEOSITE,category-scholar-cn,{DIRECT_DUAL_NAME}",
        # 11. 游戏平台下载 CDN 直连（Steam/Epic/Riot/主机下载不耗 VPS 流量，商店/社区仍走代理）
        f"RULE-SET,游戏下载直连,{DIRECT_DUAL_NAME}",
        f"GEOSITE,category-game-platforms-download,{DIRECT_DUAL_NAME}",
        # 12. 国内网站与 IP 直连（双栈自适应）
        f"RULE-SET,国内高频网站,{DIRECT_DUAL_NAME}",
        f"GEOSITE,aliyun,{DIRECT_DUAL_NAME}",
        f"GEOSITE,cn,{DIRECT_DUAL_NAME}",
        f"GEOSITE,apple-cn,{DIRECT_DUAL_NAME}",
        f"GEOSITE,microsoft@cn,{DIRECT_DUAL_NAME}",
        f"DOMAIN-SUFFIX,cn,{DIRECT_DUAL_NAME}",
        f"GEOIP,CN,{DIRECT_DUAL_NAME},no-resolve",
        # 13. 节点服务器规则 & 真·全局海外 QUIC 拦截 & 兜底代理
        "RULE-SET,备用节点直连,DIRECT",
        GLOBAL_OVERSEAS_QUIC_REJECT,
        f"RULE-SET,主用节点代理,{TOP_GROUP_NAME}",
        f"MATCH,{TOP_GROUP_NAME}",
    ]
    return rule_providers, rules


def apply_lan_bypass(config, prepend_rules=True):
    tun = config.setdefault("tun", {})
    if not isinstance(tun, dict):
        raise ValueError("Clash tun is not a YAML mapping")
    existing = tun.get("route-exclude-address", [])
    if not isinstance(existing, list):
        raise ValueError("Clash route-exclude-address is not a list")
    tun["route-exclude-address"] = list(
        dict.fromkeys([*existing, *LAN_BYPASS_CIDRS, *RUSTDESK_TUN_EXCLUDES])
    )
    dns = config.get("dns")
    if isinstance(dns, dict):
        fake_filter = dns.get("fake-ip-filter", [])
        if isinstance(fake_filter, list):
            cleaned_filter = [item for item in fake_filter if item not in STRIP_FAKE_IP_FILTER]
            dns["fake-ip-filter"] = list(
                dict.fromkeys([*RUSTDESK_FAKE_IP_FILTER, *DOMESTIC_FAKE_IP_FILTER, *cleaned_filter])
            )
    if prepend_rules:
        private_rules = [f"IP-CIDR,{cidr},DIRECT,no-resolve" for cidr in LAN_BYPASS_CIDRS]
        rules = config.get("rules", [])
        private_rules.extend(rule for rule in rules if rule in LAN_DIRECT_RULES)
        private_rules.extend(rule for rule in LOCAL_MULTICAST_AND_IPV6 if rule not in private_rules)
        if BROWSER_DOMESTIC_DOH_REJECT not in private_rules:
            private_rules.append(BROWSER_DOMESTIC_DOH_REJECT)
        private_rules.extend(rule for rule in DOMESTIC_DNS_DIRECT_RULES if rule not in private_rules)
        private_rules.extend(rule for rule in RUSTDESK_DIRECT_RULES if rule not in private_rules)
        config["rules"] = private_rules + [r for r in rules if r not in private_rules]


def patch_clash(la_payload, uslite_payload=None):
    config = yaml.safe_load(la_payload)
    if not isinstance(config, dict):
        raise ValueError("Clash subscription is not a YAML mapping")

    config["unified-delay"] = True
    config["geo-auto-update"] = True
    config["geo-update-interval"] = 24
    profile = config.setdefault("profile", {})
    if not isinstance(profile, dict):
        raise ValueError("Clash profile is not a YAML mapping")
    profile["store-selected"] = True
    profile["store-fake-ip"] = True
    config["log-level"] = "warning"
    config["geox-url"] = {
        "geoip": f"{GEOX_MIRROR_BASE}/geoip.dat",
        "geosite": f"{GEOX_MIRROR_BASE}/geosite.dat",
        "mmdb": f"{GEOX_MIRROR_BASE}/country.mmdb",
        "asn": f"{GEOX_MIRROR_BASE}/GeoLite2-ASN.mmdb",
    }

    sniffer = config.setdefault("sniffer", {})
    if isinstance(sniffer, dict):
        sniffer["enable"] = True
        sniffer["force-dns-mapping"] = True
        # Do NOT sniff raw bare-IP binary protocols (e.g., stock quote servers on 8601/8602/8818/7709/9601)
        sniffer["parse-pure-ip"] = False
        sniffer["override-destination"] = True
        sniff = sniffer.setdefault("sniff", {})
        if isinstance(sniff, dict):
            sniff["QUIC"] = {"ports": [443]}
            sniff["TLS"] = {"ports": [443]}
            sniff["HTTP"] = {"ports": [80], "override-destination": True}
        existing_skip = sniffer.get("skip-domain", [])
        if not isinstance(existing_skip, list):
            existing_skip = []
        sniffer["skip-domain"] = list(dict.fromkeys([*existing_skip, *SNIFFER_SKIP_DOMAINS]))

    la_raw_proxies = config.get("proxies", [])
    if not isinstance(la_raw_proxies, list):
        raise ValueError("Clash proxies is not a list")

    la_proxies = normalize_clash_region_proxies(la_raw_proxies, "la", LA_IPV4_HOST)
    if not la_proxies:
        raise ValueError("No supported LA VLESS or TUIC nodes found")

    uslite_proxies = []
    if uslite_payload:
        try:
            ul_cfg = yaml.safe_load(uslite_payload)
            if isinstance(ul_cfg, dict) and isinstance(ul_cfg.get("proxies"), list):
                uslite_proxies = normalize_clash_region_proxies(
                    ul_cfg["proxies"], "uslite", USLITE_IPV4_HOST
                )
        except Exception as exc:
            print(f"[WARN] Failed parsing USLite Clash payload, falling back to LA only: {exc}", flush=True)

    # Dual-stack adaptive direct outbound:
    # - IPv4-only Wi-Fi: immediately connects via domestic IPv4 direct (0ms wait, never leaks to proxy)
    # - Dual-stack campus/home IPv6: Happy Eyeballs races IPv6 & IPv4 seamlessly without stalling
    direct_dual_proxy = {
        "name": DIRECT_DUAL_NAME,
        "type": "direct",
        "udp": True,
        "ip-version": "dual",
    }
    # Ultra-clean 2-layer Clash UI: ONLY 1 group ("节点选择") -> 2 direct TUIC v5 leaf nodes.
    # No nested fallback groups, no TUIC/VLESS/v4/v6 labels; both IPv4 & IPv6 targets work from any network.
    # (?format=raw continues to publish all emergency VLESS/IPv6 endpoints.)
    def pick_primary_node(nodes, region_label):
        # Prefer TUIC IPv4 (proven fastest & works from both IPv4-only and dual-stack networks)
        for p in nodes:
            if p.get("type") == "tuic" and not is_ipv6_proxy(p):
                chosen = copy.deepcopy(p)
                chosen["name"] = region_label
                return chosen
        for p in nodes:
            if p.get("type") == "tuic":
                chosen = copy.deepcopy(p)
                chosen["name"] = region_label
                return chosen
        chosen = copy.deepcopy(nodes[0])
        chosen["name"] = region_label
        return chosen

    def pick_tcp_node(nodes, region_label):
        # Emergency TCP fallback (VLESS WS+TLS on 443/TCP) for networks with strict UDP/QUIC QoS
        for p in nodes:
            if p.get("type") == "vless" and not is_ipv6_proxy(p):
                chosen = copy.deepcopy(p)
                chosen["name"] = region_label
                chosen["udp"] = True
                return chosen
        for p in nodes:
            if p.get("type") == "vless":
                chosen = copy.deepcopy(p)
                chosen["name"] = region_label
                chosen["udp"] = True
                return chosen
        return None

    la_leaf = pick_primary_node(la_proxies, LA_REGION_NAME)
    final_proxies = [direct_dual_proxy, la_leaf]
    top_regions = [LA_REGION_NAME]

    if uslite_proxies:
        ul_leaf = pick_primary_node(uslite_proxies, USLITE_REGION_NAME)
        final_proxies.append(ul_leaf)
        top_regions.append(USLITE_REGION_NAME)

    la_tcp_label = f"{LA_REGION_NAME}-TCP"
    la_tcp_leaf = pick_tcp_node(la_proxies, la_tcp_label)
    if la_tcp_leaf:
        final_proxies.append(la_tcp_leaf)
        top_regions.append(la_tcp_label)

    config["proxies"] = final_proxies
    config["proxy-groups"] = [
        {
            "name": TOP_GROUP_NAME,
            "type": "select",
            "proxies": top_regions,
        },
        {
            "name": "GLOBAL",
            "type": "select",
            "proxies": [TOP_GROUP_NAME, *top_regions, DIRECT_DUAL_NAME, "DIRECT"],
        },
    ]

    rule_providers, clean_rules = build_clash_rule_providers_and_rules()
    config["rule-providers"] = rule_providers
    config["rules"] = clean_rules

    apply_dns_and_ipv6_leak_hardening(config)
    apply_lan_bypass(config, prepend_rules=False)

    return yaml.safe_dump(
        config,
        allow_unicode=True,
        default_flow_style=False,
        sort_keys=False,
    ).encode()


def normalize_json_region_outbounds(raw_outbounds, region, ipv4_fallback_host):
    nodes = [
        copy.deepcopy(o)
        for o in raw_outbounds
        if isinstance(o, dict) and o.get("type") in {"vless", "tuic"}
    ]
    clones = []
    for protocol in ("vless", "tuic"):
        proto_nodes = [o for o in nodes if o.get("type") == protocol]
        if not proto_nodes:
            continue
        has_v4 = any(canonical_ip(o.get("server")) == ipv4_fallback_host for o in proto_nodes)
        if not has_v4:
            v6_nodes = [o for o in proto_nodes if ":" in str(canonical_ip(o.get("server")))]
            if len(v6_nodes) == 1:
                v4 = copy.deepcopy(v6_nodes[0])
                v4["server"] = ipv4_fallback_host
                v4["server_port"] = PUBLISHED_FALLBACK_PORT
                clones.append(v4)
    nodes.extend(clones)

    for ob in nodes:
        srv = canonical_ip(ob.get("server"))
        ob["server"] = srv
        if srv == ipv4_fallback_host:
            ob["server_port"] = PUBLISHED_FALLBACK_PORT
        ob["tag"] = node_internal_name(region, ob["type"], ":" in str(srv))

    ordered = []
    for protocol in ("tuic", "vless"):
        pnodes = [o for o in nodes if o.get("type") == protocol]
        pnodes.sort(key=lambda o: 0 if ":" in str(o.get("server", "")) else 1)
        ordered.extend(pnodes)
    return ordered


def patch_json(la_payload, uslite_payload=None):
    config = json.loads(la_payload)
    if not isinstance(config, dict):
        raise ValueError("JSON subscription is not an object")

    outbounds = config.get("outbounds", [])
    if not isinstance(outbounds, list):
        raise ValueError("JSON subscription outbounds is not a list")

    la_nodes = normalize_json_region_outbounds(outbounds, "la", LA_IPV4_HOST)
    uslite_nodes = []
    if uslite_payload:
        try:
            ul_cfg = json.loads(uslite_payload)
            if isinstance(ul_cfg, dict) and isinstance(ul_cfg.get("outbounds"), list):
                uslite_nodes = normalize_json_region_outbounds(
                    ul_cfg["outbounds"], "uslite", USLITE_IPV4_HOST
                )
        except Exception as exc:
            print(f"[WARN] Failed parsing USLite JSON payload, falling back to LA only: {exc}", flush=True)

    non_proxy_outbounds = [
        o for o in outbounds
        if isinstance(o, dict) and o.get("type") not in {"vless", "tuic", "selector", "urltest"}
    ]

    top_regions = [LA_REGION_NAME]
    region_groups = [
        {
            "type": "urltest",
            "tag": LA_REGION_NAME,
            "outbounds": [o["tag"] for o in la_nodes],
            "url": "https://www.gstatic.com/generate_204",
            "interval": "1m",
            "tolerance": 50,
        }
    ]
    if uslite_nodes:
        top_regions.append(USLITE_REGION_NAME)
        region_groups.append(
            {
                "type": "urltest",
                "tag": USLITE_REGION_NAME,
                "outbounds": [o["tag"] for o in uslite_nodes],
                "url": "https://www.gstatic.com/generate_204",
                "interval": "1m",
                "tolerance": 50,
            }
        )

    top_selector = {
        "type": "selector",
        "tag": TOP_GROUP_NAME,
        "outbounds": top_regions,
        "default": LA_REGION_NAME,
    }
    config["outbounds"] = [top_selector, *region_groups, *la_nodes, *uslite_nodes, *non_proxy_outbounds]
    config = patch_json_proxy_references(config)

    inbounds = config.get("inbounds")
    if isinstance(inbounds, list):
        for inbound in inbounds:
            if isinstance(inbound, dict) and inbound.get("type") == "tun":
                inbound["strict_route"] = True
                existing_excl = inbound.get("route_exclude_address") or []
                if isinstance(existing_excl, list):
                    inbound["route_exclude_address"] = list(
                        dict.fromkeys([*existing_excl, *LAN_BYPASS_CIDRS, *RUSTDESK_TUN_EXCLUDES])
                    )

    # Harden DNS for sing-box JSON clients as well
    dns = config.get("dns")
    if isinstance(dns, dict):
        dns["final"] = "remote-dns"
        servers = dns.get("servers")
        if isinstance(servers, list):
            if not any(isinstance(s, dict) and s.get("tag") == "remote-dns" for s in servers):
                servers.insert(
                    0,
                    {
                        "tag": "remote-dns",
                        "type": "https",
                        "server": "1.1.1.1",
                        "detour": TOP_GROUP_NAME,
                    },
                )

    rules = config.get("route", {}).get("rules") if isinstance(config.get("route"), dict) else None
    if isinstance(rules, list):
        protected_domains = list((*AI_AND_PROTECTED_DOMAINS, *LEAK_TEST_DOMAINS))
        # Preserve upstream leading sniff / hijack-dns / clash_mode rules at the very top!
        head_rules = []
        body_rules = []
        for r in rules:
            if isinstance(r, dict) and (
                r.get("action") in {"sniff", "hijack-dns"}
                or "clash_mode" in r
            ):
                head_rules.append(r)
            else:
                body_rules.append(r)
        if not any(isinstance(r, dict) and r.get("action") == "hijack-dns" for r in head_rules):
            head_rules.append({"protocol": "dns", "action": "hijack-dns"})

        prepend_rules = [
            {"ip_is_private": True, "action": "route", "outbound": "direct"},
            # Block browsers from bypassing local DNS via Chinese DoH/DoT
            {
                "port": [443, 853],
                "domain": ["dns.alidns.com", "doh.pub", "dns.pub"],
                "process_name": list(BROWSER_AND_AI_PROCESSES),
                "action": "reject",
            },
            {
                "port": [443, 853],
                "ip_cidr": ["223.5.5.5/32", "223.6.6.6/32", "119.29.29.29/32", "1.12.12.12/32", "120.53.53.53/32"],
                "process_name": list(BROWSER_AND_AI_PROCESSES),
                "action": "reject",
            },
            # Domestic DNS & RustDesk stay direct
            {"ip_cidr": ["223.5.5.5/32", "223.6.6.6/32", "119.29.29.29/32", "114.114.114.114/32"], "action": "route", "outbound": "direct"},
            {"domain": ["dns.alidns.com", "doh.pub", "dns.pub"], "action": "route", "outbound": "direct"},
            *( [{"domain_suffix": list(PRIVATE_DIRECT_DOMAINS), "action": "route", "outbound": "direct"}] if PRIVATE_DIRECT_DOMAINS else [] ),
            {"ip_cidr": list(RUSTDESK_TUN_EXCLUDES), "action": "route", "outbound": "direct"},
            {"process_name": list(RUSTDESK_PROCESS_NAMES), "action": "route", "outbound": "direct"},
            {"port": [22115, 22116, 22117, 21118, 21128], "action": "route", "outbound": "direct"},
            # Protected AI & leak-test domains: reject QUIC UDP/443, force proxy
            {"network": ["udp"], "port": [443], "domain_suffix": protected_domains, "action": "reject"},
            {"domain_suffix": protected_domains, "action": "route", "outbound": TOP_GROUP_NAME},
            {"network": ["udp"], "port": [443], "ip_cidr": ["1.1.1.1/32", "8.8.8.8/32"], "action": "reject"},
            {"ip_cidr": ["1.1.1.1/32", "8.8.8.8/32"], "action": "route", "outbound": TOP_GROUP_NAME},
            # Domestic IM & stock trading desktop apps stay 100% direct
            {"process_name": ["WeChat.exe", "Weixin.exe", "WeChatPlayer.exe", "QQ.exe", "QQNT.exe", "TIM.exe", *STOCK_DIRECT_PROCESSES], "action": "route", "outbound": "direct"},
            {"domain_suffix": list(STOCK_DIRECT_DOMAINS), "action": "route", "outbound": "direct"},
            # True global browser QUIC reject + WebRTC UDP lockdown (above domestic domain rules!)
            {"network": ["udp"], "port": [443], "process_name": list(BROWSER_AND_AI_PROCESSES), "action": "reject"},
            {"domain_regex": [r"(^|\.)(stun|turn)[0-9]*[.-]"], "action": "route", "outbound": TOP_GROUP_NAME},
            {"port_range": ["3478:3481", "19302:19309"], "action": "route", "outbound": TOP_GROUP_NAME},
            {"port": [5349], "action": "route", "outbound": TOP_GROUP_NAME},
            {
                "network": ["udp"],
                "process_name": list(BROWSER_AND_AI_PROCESSES),
                "action": "route",
                "outbound": TOP_GROUP_NAME,
            },
            # Academic journals & conferences (proxy-only blocked tools first, then silent direct)
            {"domain_suffix": list(ACADEMIC_PROXY_ONLY_DOMAINS), "action": "route", "outbound": TOP_GROUP_NAME},
            {
                "domain_suffix": list((*ACADEMIC_EXTRA_DOMAINS, *ACADEMIC_CORE_PUBLISHERS_FOR_JSON)),
                "action": "route",
                "outbound": "direct",
            },
            # Domestic sites direct
            {"domain_suffix": list(DOMESTIC_DIRECT_DOMAINS), "action": "route", "outbound": "direct"},
        ]
        append_rules = [
            {"ip_cidr": [f"{USLITE_IPV4_HOST}/32", USLITE_IPV6_CIDR], "action": "route", "outbound": "direct"},
            # True global overseas QUIC reject (covers 100% of non-CN websites/apps without any domain list)
            {"network": ["udp"], "port": [443], "action": "reject"},
            {"ip_cidr": [c for c in (f"{LA_IPV4_HOST}/32" if LA_IPV4_HOST else "", f"{LA_IPV6_HOST}/128" if LA_IPV6_HOST else "") if c], "action": "route", "outbound": TOP_GROUP_NAME},
        ]
        config["route"]["rules"] = head_rules + prepend_rules + body_rules + append_rules

    return json.dumps(config, ensure_ascii=False, separators=(",", ":")).encode()


def normalize_raw_links(payload, region, ipv4_fallback_host, active_protocols=None):
    decoded = base64.b64decode(payload, validate=True).decode()
    links = [
        line.strip()
        for line in decoded.splitlines()
        if line.strip()
        and line.strip().startswith(("vless://", "tuic://"))
        and (active_protocols is None or line.strip().split(":", 1)[0] in active_protocols)
    ]
    clones = []
    for link in links:
        if f"@{ipv4_fallback_host}:" in link:
            continue
        authority_start = link.find("@[")
        authority_end = link.find("]:443?", authority_start)
        if authority_start < 0 or authority_end < 0:
            continue
        ipv4 = (
            link[: authority_start + 1]
            + f"{ipv4_fallback_host}:{PUBLISHED_FALLBACK_PORT}?"
            + link[authority_end + len("]:443?") :]
        )
        clones.append(ipv4)
    renamed = []
    for link in links + clones:
        protocol = link.split(":", 1)[0]
        ipv6 = "@[" in link
        base, _separator, _fragment = link.partition("#")
        fragment = urllib.parse.quote(node_internal_name(region, protocol, ipv6), safe="")
        renamed.append(base + "#" + fragment)
    return renamed


def patch_raw(la_payload, uslite_payload=None):
    active_protocols = active_inbound_protocols()
    la_links = normalize_raw_links(la_payload, "la", LA_IPV4_HOST, active_protocols=active_protocols)
    if not la_links:
        raise ValueError("No supported LA VLESS or TUIC raw links found")
    uslite_links = []
    if uslite_payload:
        try:
            uslite_links = normalize_raw_links(uslite_payload, "uslite", USLITE_IPV4_HOST, active_protocols=None)
        except Exception as exc:
            print(f"[WARN] Failed parsing USLite raw payload, falling back to LA only: {exc}", flush=True)
    return base64.b64encode(("\n".join(la_links + uslite_links) + "\n").encode())


def fetch_uslite_upstream(client_name, query, head_only, user_agent):
    if not USLITE_UPSTREAM_BASE or not client_name:
        return None
    qs = urllib.parse.urlencode(query)
    base = USLITE_UPSTREAM_BASE.rstrip("/") + "/" + urllib.parse.quote(client_name, safe="")
    url = base + (f"?{qs}" if qs else "")
    req = urllib.request.Request(
        url,
        method="HEAD" if head_only else "GET",
        headers={"User-Agent": user_agent},
    )
    ctx = ssl.create_default_context()
    try:
        with urllib.request.urlopen(req, timeout=5, context=ctx) as resp:
            return b"" if head_only else resp.read()
    except urllib.error.HTTPError as exc:
        if exc.code != 404:
            print(f"[WARN] Backup upstream HTTP {exc.code}", flush=True)
        return None
    except Exception:
        print("[WARN] Backup upstream unavailable, falling back to primary", flush=True)
        return None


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

        path_segments = [seg for seg in target.path.split("/") if seg]
        client_name = path_segments[-1] if len(path_segments) >= 2 else ""

        upstream_path = urllib.parse.urlunsplit(
            ("", "", target.path, urllib.parse.urlencode(query), "")
        )
        ua = self.headers.get("User-Agent", "s-ui-sub-proxy")
        request = urllib.request.Request(
            UPSTREAM + upstream_path,
            method="HEAD" if head_only else "GET",
            headers={"User-Agent": ua},
        )

        try:
            with urllib.request.urlopen(request, timeout=15) as response:
                body = b"" if head_only else response.read()
                uslite_body = None
                if not head_only and body and (is_clash or is_json or is_raw):
                    uslite_body = fetch_uslite_upstream(client_name, query, head_only=False, user_agent=ua)
                if is_clash and body:
                    body = patch_clash(body, uslite_body)
                elif is_json and body:
                    body = patch_json(body, uslite_body)
                elif is_raw and body:
                    body = patch_raw(body, uslite_body)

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
        except (urllib.error.URLError, ValueError, yaml.YAMLError):
            message = b"Subscription proxy error"
            self.send_response(502)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(message)))
            self.end_headers()
            if not head_only:
                self.wfile.write(message)

    def log_message(self, message, *args):
        # Do not log request paths that contain subscription tokens.
        if args:
            print("%s - status=%s" % (self.address_string(), args[-2] if len(args) >= 2 else "ok"), flush=True)


def main():
    server = DualStackServer((LISTEN_HOST, LISTEN_PORT), SubscriptionHandler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(CERT_FILE, KEY_FILE)
    server.ssl_context = context
    server.serve_forever()


if __name__ == "__main__":
    main()
