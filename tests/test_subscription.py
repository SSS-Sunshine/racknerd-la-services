import copy
import importlib.util
from pathlib import Path
import unittest
import yaml

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('subscription', ROOT/'src/subscription_proxy.py')
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)

class SubscriptionTests(unittest.TestCase):
 def fixture(self):
  return {'proxies':[
   {'name':'test-v6-vless','type':'vless','server':'2001:db8::10','port':443,'network':'ws','tls':True},
   {'name':'test-v6-tuic','type':'tuic','server':'2001:db8::10','port':443}],
   'rules':['DOMAIN-SUFFIX,cn,DIRECT','DOMAIN-SUFFIX,edu.cn,DIRECT','GEOIP,CN,DIRECT','MATCH,Proxy']}
 def test_protocols_groups_and_fallback(self):
  y=yaml.safe_load(m.patch_clash(yaml.safe_dump(self.fixture()).encode()))
  nodes=[p for p in y['proxies'] if p['type'] in ('tuic','vless')]
  self.assertEqual(len(nodes),4)
  self.assertEqual(y['proxy-groups'][0]['proxies'][0],m.GROUP_NAMES['tuic'])
  for group in y['proxy-groups'][1:]:
   self.assertIn('IPv6',group['proxies'][0]);self.assertIn('IPv4',group['proxies'][1])
  self.assertTrue(y['geo-auto-update']);self.assertEqual(y['geo-update-interval'],24)
  self.assertEqual(y['log-level'],'warning');self.assertTrue(y['profile']['store-selected'])
 def test_auth_guard_and_rule_dedup(self):
  x=self.fixture();x['rules']+=['DOMAIN-SUFFIX,cn,DIRECT']
  y=yaml.safe_load(m.patch_clash(yaml.safe_dump(x).encode()))
  self.assertEqual(len(y['rules']),len(set(y['rules'])))
  offset=len(m.LAN_BYPASS_CIDRS)+len(m.LOCAL_MULTICAST_AND_IPV6)
  self.assertTrue(y['rules'][offset].startswith('AND,((NETWORK,UDP),(DST-PORT,443)'))
  self.assertIn('DOMAIN-SUFFIX,openai.com,'+m.TOP_GROUP_NAME,y['rules'][offset:offset+6])
  self.assertNotIn('DOMAIN-SUFFIX,edu.cn,DIRECT-V6',y['rules'])
 def test_lan_bypass_preserves_existing_exclusions(self):
  x=self.fixture()
  x['tun']={'route-exclude-address':['100.64.0.0/10','10.0.0.0/8']}
  x['rules']+=['IP-CIDR,10.0.0.0/8,DIRECT,no-resolve']
  y=yaml.safe_load(m.patch_clash(yaml.safe_dump(x).encode()))
  self.assertEqual(y['tun']['route-exclude-address'],['100.64.0.0/10',*m.LAN_BYPASS_CIDRS])
  for cidr,rule in zip(m.LAN_BYPASS_CIDRS,y['rules'],strict=False):
   self.assertEqual(rule,f'IP-CIDR,{cidr},DIRECT,no-resolve')
   self.assertEqual(y['rules'].count(rule),1)
 def test_webrtc_routing_precedes_regional_direct_without_proxying_lan(self):
  fixture = self.fixture()
  local_rules = [
   'DOMAIN-SUFFIX,local,DIRECT',
   'IP-CIDR,100.64.0.0/10,DIRECT,no-resolve',
  ]
  fixture['rules'].extend(local_rules + [m.WEBRTC_ROUTE, m.PUBLIC_UDP_ROUTE])
  rules = yaml.safe_load(m.patch_clash(yaml.safe_dump(fixture).encode()))['rules']
  quic_guard = next(rule for rule in rules if rule.startswith('AND,((NETWORK,UDP),(DST-PORT,443)'))
  next_rules = [quic_guard, m.WEBRTC_ROUTE, m.PUBLIC_UDP_ROUTE, 'GEOIP,CN,DIRECT-V6', 'MATCH,' + m.TOP_GROUP_NAME]
  self.assertEqual([r for r in rules if r in next_rules], next_rules)
  for rule in [*local_rules, *m.LOCAL_MULTICAST_AND_IPV6]:
   self.assertLess(rules.index(rule), rules.index(quic_guard))
 def test_expiry_preserved(self):
  self.assertEqual(m.subscription_userinfo_with_reset('expire=123; upload=2'),'expire=123; upload=2')
  self.assertIn('expire=',m.subscription_userinfo_with_reset('upload=2; expire=0'))
 def test_invalid_payload(self):
  with self.assertRaises(ValueError):m.patch_clash(b'[]')

if __name__=='__main__':unittest.main()
