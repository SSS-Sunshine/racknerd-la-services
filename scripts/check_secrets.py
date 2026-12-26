"""Fail closed on private artifacts or credential values; report filenames only."""
from pathlib import Path
import ipaddress
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
BLOCKED_SUFFIXES = {'.pem', '.key', '.crt', '.db', '.sqlite', '.etl', '.pcap', '.pcapng', '.log', '.exe', '.zip', '.gz'}
# Public well-known DNS resolvers, multicast bases, and Telegram official AS62041 CIDR bases.
ALLOWED_PUBLIC_IPS = {
    # Multicast bases
    '224.0.0.0', 'ff00::',
    # Public DNS resolvers (AliDNS, DNSPod, 114, Cloudflare, Google)
    '1.1.1.1', '8.8.8.8', '1.12.12.12', '114.114.114.114',
    '119.29.29.29', '120.53.53.53', '223.5.5.5', '223.6.6.6',
    # Telegram official AS62041 IPv4/IPv6 CIDR bases
    '91.105.192.0', '91.108.4.0', '91.108.8.0', '91.108.16.0',
    '91.108.56.0', '95.161.64.0', '149.154.160.0', '185.76.151.0',
    '2001:67c:4e8::', '2001:b28:f23c::', '2001:b28:f23f::', '2a0a:f280::',
}
PATTERNS = [
    re.compile(r'-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----'),
    re.compile(r'\b(?:gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,})'),
    re.compile(r'\bshare_[A-Za-z0-9_-]{16,}'),
    re.compile(r'(?i)(?:uuid|password|token|secret)\s*[=:]\s*[\"\x27]?[A-Za-z0-9_-]{20,}'),
    re.compile(r'https?://[^\s/]+/[^\s]*[A-Za-z0-9_-]{30,}'),
    re.compile(r'\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b'),
    re.compile(r'(?i)(?:88byt|oolobot|openembody|racknerd-b0a523b|us-1g-3rf3hs|sunbingxu)'),
]
errors = []
for p in ROOT.rglob('*'):
    if not p.is_file() or any(x in {'.git', '.venv', '__pycache__'} for x in p.relative_to(ROOT).parts):
        continue
    if p.suffix in BLOCKED_SUFFIXES or p.name == '.env' or (p.name.endswith('.env') and not p.name.endswith('.example')):
        errors.append((str(p.relative_to(ROOT)), 'forbidden artifact'))
        continue
    try:
        text = p.read_text(encoding='utf-8')
    except UnicodeDecodeError:
        errors.append((str(p.relative_to(ROOT)), 'binary/non-UTF8'))
        continue
    # The scanner contains detection signatures by design, never runtime secret values.
    if p.resolve() == Path(__file__).resolve():
        continue
    if any(pattern.search(text) for pattern in PATTERNS):
        errors.append((str(p.relative_to(ROOT)), 'sensitive pattern'))
    for candidate in re.findall(r'(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])', text):
        try:
            address = ipaddress.ip_address(candidate)
        except ValueError:
            continue
        if address.is_global and str(address) not in ALLOWED_PUBLIC_IPS:
            errors.append((str(p.relative_to(ROOT)), f'public production IPv4: {candidate}'))
    for candidate in re.findall(r'(?<![\w:])[0-9a-fA-F]*:[0-9a-fA-F:]+(?![\w:])', text):
        try:
            address = ipaddress.ip_address(candidate)
        except ValueError:
            continue
        if address.version == 6 and address.is_global and str(address) not in ALLOWED_PUBLIC_IPS:
            errors.append((str(p.relative_to(ROOT)), f'public production IPv6: {candidate}'))

if errors:
    for name, reason in errors:
        print(name, reason)
    sys.exit(1)
print('Secret/artifact scan passed')
