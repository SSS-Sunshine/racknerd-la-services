#!/usr/bin/env python3
"""Peer-side receiver for bidirectional nftables Fail2ban sync (reads stdin, prints local bans)."""
import ipaddress
import os
import subprocess
import sys

DEFAULT_WHITELIST = "127.0.0.0/8,::1/128,192.0.2.10/32,2001:db8::10/128,198.51.100.10/32,2001:db8:1::/64"
WHITELIST_NETS = [
    ipaddress.ip_network(x.strip(), strict=False)
    for x in os.environ.get("BAN_SYNC_WHITELIST", DEFAULT_WHITELIST).split(",")
    if x.strip()
]


def allowed(ip_str):
    try:
        ip = ipaddress.ip_address(ip_str.strip())
    except ValueError:
        return None
    if any(ip in net for net in WHITELIST_NETS):
        return None
    return ip


def local_f2b_banned():
    out = set()
    try:
        jails = subprocess.check_output(
            ["fail2ban-client", "status"], text=True, stderr=subprocess.DEVNULL
        )
        for line in jails.splitlines():
            if "Jail list:" in line:
                for name in [x.strip() for x in line.split("Jail list:", 1)[1].split(",") if x.strip()]:
                    st = subprocess.check_output(
                        ["fail2ban-client", "status", name], text=True, stderr=subprocess.DEVNULL
                    )
                    for sline in st.splitlines():
                        if "Banned IP list:" in sline:
                            for tok in sline.split("Banned IP list:", 1)[1].split():
                                ip = allowed(tok)
                                if ip:
                                    out.add(ip)
    except Exception:
        pass
    return out


def main():
    incoming = set()
    for line in sys.stdin:
        ip = allowed(line)
        if ip:
            incoming.add(ip)

    v4 = sorted({str(ip) for ip in incoming if ip.version == 4})
    v6 = sorted({str(ip) for ip in incoming if ip.version == 6})
    nft_lines = [
        "table inet shared_f2b",
        "flush table inet shared_f2b",
        "table inet shared_f2b {",
        "  set blocked_v4 {",
        "    type ipv4_addr",
        f"    elements = {{ {', '.join(v4)} }}" if v4 else "",
        "  }",
        "  set blocked_v6 {",
        "    type ipv6_addr",
        f"    elements = {{ {', '.join(v6)} }}" if v6 else "",
        "  }",
        "  chain input {",
        "    type filter hook input priority filter - 6; policy accept;",
        "    ip saddr @blocked_v4 drop",
        "    ip6 saddr @blocked_v6 drop",
        "  }",
        "}",
    ]
    nft_text = "\n".join(line for line in nft_lines if line) + "\n"
    os.makedirs("/etc/nftables.d", exist_ok=True)
    with open("/etc/nftables.d/shared-f2b.nft", "w", encoding="utf-8") as handle:
        handle.write(nft_text)
    subprocess.run(
        ["nft", "add", "table", "inet", "shared_f2b"],
        check=False,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    subprocess.run(["nft", "-f", "/etc/nftables.d/shared-f2b.nft"], check=True)

    for ip in sorted(local_f2b_banned(), key=lambda x: (x.version, int(x))):
        print(str(ip))


if __name__ == "__main__":
    main()
