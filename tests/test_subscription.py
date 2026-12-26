import importlib.util
from pathlib import Path
import unittest
import yaml

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('subscription', ROOT / 'src/subscription_proxy.py')
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


class SubscriptionTests(unittest.TestCase):
    def fixture_la(self):
        return {
            'proxies': [
                {'name': 'test-v6-vless', 'type': 'vless', 'server': '2001:db8::10', 'port': 443, 'network': 'ws', 'tls': True},
                {'name': 'test-v6-tuic', 'type': 'tuic', 'server': '2001:db8::10', 'port': 443},
            ],
            'rules': ['DOMAIN-SUFFIX,cn,DIRECT', 'DOMAIN-SUFFIX,edu.cn,DIRECT', 'GEOIP,CN,DIRECT', 'MATCH,Proxy'],
        }

    def fixture_backup(self):
        return {
            'proxies': [
                {'name': 'bak-v6-tuic', 'type': 'tuic', 'server': '2001:db8:1::1', 'port': 443},
            ],
            'rules': [],
        }

    def test_single_and_dual_node_groups_and_profile(self):
        y = yaml.safe_load(
            m.patch_clash(
                yaml.safe_dump(self.fixture_la()).encode(),
                yaml.safe_dump(self.fixture_backup()).encode(),
            )
        )
        groups = {g['name']: g for g in y['proxy-groups']}
        self.assertIn(m.TOP_GROUP_NAME, groups)
        self.assertEqual(
            groups[m.TOP_GROUP_NAME]['proxies'],
            [m.LA_REGION_NAME, m.USLITE_REGION_NAME, f'{m.LA_REGION_NAME}-TCP'],
        )
        self.assertEqual(groups['GLOBAL']['proxies'][0], m.TOP_GROUP_NAME)
        self.assertTrue(y['geo-auto-update'])
        self.assertEqual(y['geo-update-interval'], 24)
        self.assertEqual(y['log-level'], 'warning')
        self.assertTrue(y['profile']['store-selected'])
        self.assertTrue(y['profile']['store-fake-ip'])
        self.assertTrue(y['unified-delay'])

    def test_dns_ipv6_and_webrtc_leak_hardening(self):
        y = yaml.safe_load(m.patch_clash(yaml.safe_dump(self.fixture_la()).encode()))
        self.assertTrue(y['ipv6'])
        self.assertTrue(y['tun']['strict-route'])
        self.assertTrue(y['tun']['endpoint-independent-nat'])
        self.assertTrue(y['dns']['respect-rules'])
        self.assertFalse(y['dns']['prefer-h3'])
        self.assertIn('fake-ip-range6', y['dns'])

        rules = y['rules']
        self.assertEqual(len(rules), len(set(rules)))
        self.assertIn(f'RULE-SET,AI与防漏站点,{m.TOP_GROUP_NAME}', rules)
        self.assertIn(f'GEOSITE,category-ai-!cn,{m.TOP_GROUP_NAME}', rules)
        self.assertIn(f'RULE-SET,Telegram,{m.TOP_GROUP_NAME}', rules)
        self.assertIn(f'RULE-SET,WebRTC与STUN防漏,{m.TOP_GROUP_NAME}', rules)
        self.assertIn('AND,((NETWORK,UDP),(DST-PORT,443)),REJECT', rules)
        self.assertEqual(rules[-1], f'MATCH,{m.TOP_GROUP_NAME}')

        # Inline rule-providers present and non-empty
        providers = y['rule-providers']
        for name in ('局域网与本地', 'AI与防漏站点', 'Telegram', 'WebRTC与STUN防漏', '学术顶会与投稿系统', '国内高频网站'):
            self.assertIn(name, providers)
            self.assertEqual(providers[name]['type'], 'inline')
            self.assertGreater(len(providers[name]['payload']), 0)

    def test_lan_bypass_preserves_existing_exclusions(self):
        x = self.fixture_la()
        x['tun'] = {'route-exclude-address': ['100.64.0.0/10', '10.0.0.0/8']}
        y = yaml.safe_load(m.patch_clash(yaml.safe_dump(x).encode()))
        for cidr in ('100.64.0.0/10', *m.LAN_BYPASS_CIDRS):
            self.assertIn(cidr, y['tun']['route-exclude-address'])

    def test_expiry_preserved(self):
        self.assertEqual(m.subscription_userinfo_with_reset('expire=123; upload=2'), 'expire=123; upload=2')
        self.assertIn('expire=', m.subscription_userinfo_with_reset('upload=2; expire=0'))

    def test_invalid_payload(self):
        with self.assertRaises(ValueError):
            m.patch_clash(b'[]')


if __name__ == '__main__':
    unittest.main()
