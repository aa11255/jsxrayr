#!/usr/bin/env python3
"""
XrayR 寄生模式配置生成器 (v3.5 Linux虚拟机版)
优化: 多面板支持 / Base64订阅 / DNS API交互 / 并发限制 / 自动部署
适用于: Linux 虚拟机环境
"""

import requests
import yaml
import json
import re
import os
import base64
import ipaddress
import hashlib
import random
import shutil

# --- 颜色常量 ---
# Linux 终端原生支持 ANSI 颜色
BLUE = '\033[0;34m'
GREEN = '\033[0;32m'
RED = '\033[0;31m'
YELLOW = '\033[1;33m'
CYAN = '\033[0;36m'
PLAIN = '\033[0m'

# --- 配置 ---
EXCLUDE_KEYWORDS = ["到期", "流量", "网站", "重置", "剩余", "过期", "官网", "群", "订阅", "套餐", "客服", "TG"]
USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/119.0.0.0 Safari/537.36",
    "ClashforWindows/0.20.39"
]
NODE_TYPES = {'1': 'V2ray', '2': 'Trojan', '3': 'Shadowsocks', '4': 'Shadowsocks-Plugin'}
PANEL_TYPES = ['NewV2board', 'V2board', 'SSpanel', 'PMpanel']
# Linux 虚拟机专用路径
XRAYR_PATH = "/etc/XrayR"

def get_input(prompt, default=""):
    text = f"{prompt} [{default}]: " if default else f"{prompt}: "
    value = input(text).strip()
    return value if value else default

def get_unique_tag(index, name):
    clean = re.sub(r'[^\w]', '', name)[:10]
    h = hashlib.md5(f"{index}{name}".encode()).hexdigest()[:6]
    return f"p_{index}_{clean}_{h}"

def is_ip(s):
    try:
        ipaddress.ip_address(s)
        return True
    except:
        return False

def get_sni(p):
    for key in ['sni', 'servername', 'server']:
        val = p.get(key, '')
        if val and not is_ip(val):
            return val
    return p.get('server', '')

def fetch_sub(url, retries=3):
    for i in range(retries):
        try:
            r = requests.get(url, headers={'User-Agent': random.choice(USER_AGENTS)}, timeout=20)
            if r.ok:
                return r.text
        except:
            pass
    print(f"{RED}❌ 获取失败 (重试{retries}次): {url[:50]}...{PLAIN}")
    return None


# ==================== 订阅格式解析 ====================

def decode_base64(content):
    try:
        padding = 4 - len(content) % 4
        if padding != 4:
            content += '=' * padding
        decoded = base64.b64decode(content).decode('utf-8')
        return decoded
    except:
        return None

def parse_ss_uri(uri):
    try:
        uri = uri.replace('ss://', '')
        if '#' in uri:
            uri, name = uri.rsplit('#', 1)
            name = requests.utils.unquote(name)
        else:
            name = "SS Node"
        
        if '@' in uri:
            userinfo, server_part = uri.rsplit('@', 1)
            decoded = decode_base64(userinfo) or userinfo
            if ':' in decoded:
                method, password = decoded.split(':', 1)
            else:
                return None
            server, port = server_part.split(':')
        else:
            decoded = decode_base64(uri)
            if not decoded:
                return None
            match = re.match(r'(.+?):(.+?)@(.+?):(\d+)', decoded)
            if not match:
                return None
            method, password, server, port = match.groups()
        
        return {'type': 'ss', 'name': name, 'server': server, 'port': int(port), 'cipher': method, 'password': password}
    except:
        return None

def parse_trojan_uri(uri):
    try:
        uri = uri.replace('trojan://', '')
        if '#' in uri:
            uri, name = uri.rsplit('#', 1)
            name = requests.utils.unquote(name)
        else:
            name = "Trojan Node"
        
        password, rest = uri.split('@', 1)
        server_part, params = (rest.split('?', 1) + [''])[:2]
        server, port = server_part.rsplit(':', 1)
        
        param_dict = dict(p.split('=', 1) for p in params.split('&') if '=' in p)
        
        return {
            'type': 'trojan', 'name': name, 'server': server, 'port': int(port),
            'password': password, 'sni': param_dict.get('sni', param_dict.get('peer', server)),
            'network': param_dict.get('type', 'tcp'), 'skip-cert-verify': param_dict.get('allowInsecure', '0') == '1'
        }
    except:
        return None

def parse_vmess_uri(uri):
    try:
        uri = uri.replace('vmess://', '')
        decoded = decode_base64(uri)
        if not decoded:
            return None
        data = json.loads(decoded)
        return {
            'type': 'vmess', 'name': data.get('ps', 'VMess Node'), 'server': data.get('add'),
            'port': int(data.get('port', 443)), 'uuid': data.get('id'), 'alterId': int(data.get('aid', 0)),
            'cipher': data.get('scy', 'auto'), 'network': data.get('net', 'tcp'), 'tls': data.get('tls') == 'tls',
            'sni': data.get('sni', data.get('host', '')),
            'ws-opts': {'path': data.get('path', '/'), 'headers': {'Host': data.get('host', '')} if data.get('host') else {}} if data.get('net') == 'ws' else {}
        }
    except:
        return None

def parse_vless_uri(uri):
    try:
        uri = uri.replace('vless://', '')
        if '#' in uri:
            uri, name = uri.rsplit('#', 1)
            name = requests.utils.unquote(name)
        else:
            name = "VLESS Node"
        
        uuid, rest = uri.split('@', 1)
        server_part, params = (rest.split('?', 1) + [''])[:2]
        server, port = server_part.rsplit(':', 1)
        param_dict = dict(p.split('=', 1) for p in params.split('&') if '=' in p)
        
        node = {
            'type': 'vless', 'name': name, 'server': server, 'port': int(port), 'uuid': uuid,
            'network': param_dict.get('type', 'tcp'), 'tls': param_dict.get('security') in ['tls', 'reality'],
            'sni': param_dict.get('sni', ''), 'flow': param_dict.get('flow', ''), 'client-fingerprint': param_dict.get('fp', 'chrome')
        }
        
        if param_dict.get('security') == 'reality':
            spx = param_dict.get('spx', '/')
            if spx:
                spx = requests.utils.unquote(spx)  # 解码 %2F -> /
            node['reality-opts'] = {'public-key': param_dict.get('pbk', ''), 'short-id': param_dict.get('sid', ''), 'spider-x': spx}
        if param_dict.get('type') == 'ws':
            node['ws-opts'] = {'path': param_dict.get('path', '/'), 'headers': {'Host': param_dict.get('host', '')} if param_dict.get('host') else {}}
        
        return node
    except:
        return None

def parse_subscription(content):
    content = content.strip()
    
    if content.startswith('proxies:') or content.startswith('port:') or 'proxies:' in content[:500]:
        try:
            data = yaml.safe_load(content)
            if data and 'proxies' in data:
                return data['proxies'], 'clash'
        except:
            pass
    
    decoded = decode_base64(content)
    if decoded:
        content = decoded
    
    proxies = []
    for line in content.split('\n'):
        line = line.strip()
        if not line:
            continue
        node = None
        if line.startswith('ss://'):
            node = parse_ss_uri(line)
        elif line.startswith('trojan://'):
            node = parse_trojan_uri(line)
        elif line.startswith('vmess://'):
            node = parse_vmess_uri(line)
        elif line.startswith('vless://'):
            node = parse_vless_uri(line)
        elif line.startswith(('hysteria://', 'hysteria2://', 'tuic://', 'hy2://')):
            continue
        if node:
            proxies.append(node)
    
    if proxies:
        return proxies, 'uri'
    
    try:
        data = yaml.safe_load(content)
        if data and 'proxies' in data:
            return data['proxies'], 'clash'
    except:
        pass
    
    return [], 'unknown'


# ==================== 协议解析 ====================

def parse_ss(p, tag):
    if p.get('plugin'):
        return None
    return {
        "tag": tag, "protocol": "shadowsocks",
        "settings": {"servers": [{"address": p['server'], "port": int(p['port']), "method": p['cipher'], "password": str(p['password'])}]}
    }

def parse_trojan(p, tag):
    sni = get_sni(p)
    network = p.get('network', 'tcp')
    node = {
        "tag": tag, "protocol": "trojan",
        "settings": {"servers": [{"address": p['server'], "port": int(p['port']), "password": str(p['password'])}]},
        "streamSettings": {"network": network, "security": "tls", "tlsSettings": {"serverName": sni, "allowInsecure": p.get('skip-cert-verify', False)}}
    }
    if network == 'ws':
        ws = p.get('ws-opts', {})
        hdrs = ws.get('headers', {})
        if 'Host' not in hdrs and sni:
            hdrs['Host'] = sni
        node["streamSettings"]["wsSettings"] = {"path": ws.get('path', '/'), "headers": hdrs}
    elif network == 'grpc':
        node["streamSettings"]["grpcSettings"] = {"serviceName": p.get('grpc-opts', {}).get('grpc-service-name', '')}
    return node

def parse_vmess(p, tag):
    sni = get_sni(p)
    network = p.get('network', 'tcp')
    node = {
        "tag": tag, "protocol": "vmess",
        "settings": {"vnext": [{"address": p['server'], "port": int(p['port']), "users": [{"id": p['uuid'], "alterId": int(p.get('alterId', 0)), "security": p.get('cipher', 'auto')}]}]},
        "streamSettings": {"network": network, "security": "tls" if p.get('tls') else "none"}
    }
    if p.get('tls'):
        node["streamSettings"]["tlsSettings"] = {"serverName": sni, "allowInsecure": p.get('skip-cert-verify', False)}
    if network == 'ws':
        ws = p.get('ws-opts', {})
        hdrs = ws.get('headers', {})
        if 'Host' not in hdrs and sni and p.get('tls'):
            hdrs['Host'] = sni
        node["streamSettings"]["wsSettings"] = {"path": ws.get('path', '/'), "headers": hdrs}
    elif network == 'grpc':
        node["streamSettings"]["grpcSettings"] = {"serviceName": p.get('grpc-opts', {}).get('grpc-service-name', '')}
    return node

def parse_vless(p, tag):
    sni = get_sni(p)
    network = p.get('network', 'tcp')
    reality = p.get('reality-opts', {})
    node = {
        "tag": tag, "protocol": "vless",
        "settings": {"vnext": [{"address": p['server'], "port": int(p['port']), "users": [{"id": p['uuid'], "encryption": "none", "flow": p.get('flow', '')}]}]},
        "streamSettings": {"network": network, "security": "none"}
    }
    if reality:
        node["streamSettings"]["security"] = "reality"
        spider_x = reality.get('spider-x', '/')
        if spider_x:
            spider_x = requests.utils.unquote(spider_x)  # 解码 %2F -> /
        node["streamSettings"]["realitySettings"] = {
            "serverName": p.get('sni', '') or p.get('servername', ''), "fingerprint": p.get('client-fingerprint', 'chrome'),
            "publicKey": reality.get('public-key', ''), "shortId": reality.get('short-id', ''), "spiderX": spider_x
        }
    elif p.get('tls'):
        node["streamSettings"]["security"] = "tls"
        node["streamSettings"]["tlsSettings"] = {"serverName": sni, "allowInsecure": p.get('skip-cert-verify', False)}
        if p.get('client-fingerprint'):
            node["streamSettings"]["tlsSettings"]["fingerprint"] = p['client-fingerprint']
    if network == 'ws':
        ws = p.get('ws-opts', {})
        hdrs = ws.get('headers', {})
        if 'Host' not in hdrs and sni:
            hdrs['Host'] = sni
        node["streamSettings"]["wsSettings"] = {"path": ws.get('path', '/'), "headers": hdrs}
    elif network == 'grpc':
        node["streamSettings"]["grpcSettings"] = {"serviceName": p.get('grpc-opts', {}).get('grpc-service-name', '')}
    return node

def parse_proxies(proxies, url_idx):
    nodes, skipped, incompatible = [], 0, 0
    proto_stats = {}
    for idx, p in enumerate(proxies):
        try:
            name = p.get('name', '')
            if any(k in name for k in EXCLUDE_KEYWORDS):
                continue
            ptype = p.get('type', '').lower()
            tag = get_unique_tag(f"{url_idx}_{idx}", name)
            node = None
            if ptype == 'ss':
                node = parse_ss(p, tag)
            elif ptype == 'trojan':
                node = parse_trojan(p, tag)
            elif ptype == 'vmess':
                node = parse_vmess(p, tag)
            elif ptype == 'vless':
                node = parse_vless(p, tag)
            elif ptype in ['hysteria2', 'hysteria', 'tuic', 'wireguard']:
                incompatible += 1
                continue
            if node:
                nodes.append(node)
                proto_stats[ptype] = proto_stats.get(ptype, 0) + 1
            else:
                skipped += 1
        except:
            skipped += 1
    return nodes, skipped, incompatible, proto_stats


# ==================== 配置生成 ====================

def generate_dns_config():
    return {
        "servers": [
            {"address": "https://dns.alidns.com/dns-query", "domains": ["geosite:cn", "geosite:private"], "expectIPs": ["geoip:cn"]},
            {"address": "https://dns.google/dns-query", "domains": ["geosite:geolocation-!cn"]},
            "localhost"
        ]
    }

def generate_route_config():
    """生成 route.json (负载均衡路由)"""
    return {
        "routing": {
            "domainStrategy": "IPIfNonMatch",
            "balancers": [
                {
                    "tag": "parasite_lb",
                    "selector": [
                        "p_"
                    ],
                    "strategy": {
                        "type": "random"
                    }
                }
            ],
            "rules": [
                {
                    "type": "field",
                    "network": "tcp,udp",
                    "balancerTag": "parasite_lb"
                }
            ]
        }
    }

def generate_outbound_config(outbounds, enable_concurrency_limit=False):
    """生成纯数组格式的 custom_outbound.json (官方格式)"""
    # 直接返回数组，不包含 routing/balancer
    return outbounds


def generate_node_block(panel_info, node_id, node_type):
    """生成单个节点配置块 (官方完整格式)"""
    enable_vless = "true" if node_type == "V2ray" else "false"
    disable_iv_check = "true" if node_type in ["Shadowsocks", "Shadowsocks-Plugin"] else "false"
    
    return f"""  - PanelType: "{panel_info['panel_type']}" 
    ApiConfig:
      ApiHost: "{panel_info['api_host']}"
      ApiKey: "{panel_info['api_key']}"
      NodeID: {node_id}
      NodeType: {node_type} # Node type: V2ray, Trojan, Shadowsocks, Shadowsocks-Plugin
      Timeout: 30 # Timeout for the api request
      EnableVless: {enable_vless} # Enable Vless for V2ray Type
      EnableXTLS: false # Enable XTLS for V2ray and Trojan
      SpeedLimit: 0 # Mbps, Local settings will replace remote settings, 0 means disable
      DeviceLimit: 0 # Local settings will replace remote settings, 0 means disable
      RuleListPath: # /etc/XrayR/rulelist Path to local rulelist file
    ControllerConfig:
      ListenIP: 0.0.0.0 # IP address you want to listen
      SendIP: 0.0.0.0 # IP address you want to send pacakage
      UpdatePeriodic: 60 # Time to update the nodeinfo, how many sec.
      EnableDNS: false # Use custom DNS config, Please ensure that you set the dns.json well
      DNSType: AsIs # AsIs, UseIP, UseIPv4, UseIPv6, DNS strategy
      DisableUploadTraffic: false # Disable Upload Traffic to the panel
      DisableGetRule: false # Disable Get Rule from the panel
      DisableIVCheck: {disable_iv_check} # Disable the anti-reply protection for Shadowsocks
      DisableSniffing: false # Disable domain sniffing 
      EnableProxyProtocol: false
      AutoSpeedLimitConfig:
        Limit: 0 # Warned speed. Set to 0 to disable AutoSpeedLimit (mbps)
        WarnTimes: 0 # After (WarnTimes) consecutive warnings, the user will be limited. Set to 0 to punish overspeed user immediately.
        LimitSpeed: 0 # The speedlimit of a limited user (unit: mbps)
        LimitDuration: 0 # How many minutes will the limiting last (unit: minute)
      GlobalDeviceLimitConfig:
        Enable: false # Enable the global device limit of a user
        RedisAddr: 127.0.0.1:6379 # The redis server address
        RedisPassword: YOUR PASSWORD # Redis password
        RedisDB: 0 # Redis DB
        Timeout: 5 # Timeout for redis request
        Expiry: 60 # Expiry time (second)
      EnableFallback: false # Only support for Trojan and Vless
      FallBackConfigs:  # Support multiple fallbacks
        -
          SNI: # TLS SNI(Server Name Indication), Empty for any
          Alpn: # Alpn, Empty for any
          Path: # HTTP PATH, Empty for any
          Dest: 80 # Required, Destination of fallback, check https://xtls.github.io/config/fallback/ for details.
          ProxyProtocolVer: 0 # Send PROXY protocol version, 0 for dsable
"""

def generate_config_yml_multi(panels, outbound_path):
    """生成完整 config.yml (官方完整格式)"""
    header = f"""Log:
  Level: none # Log level: none, error, warning, info, debug 
  AccessPath: # /etc/XrayR/access.Log
  ErrorPath: # /etc/XrayR/error.log
DnsConfigPath: /etc/XrayR/dns.json # Path to dns config, check https://xtls.github.io/config/dns.html for help
RouteConfigPath: /etc/XrayR/route.json # Path to route config, check https://xtls.github.io/config/routing.html for help
InboundConfigPath: # /etc/XrayR/custom_inbound.json # Path to custom inbound config, check https://xtls.github.io/config/inbound.html for help
OutboundConfigPath: {outbound_path} # Path to custom outbound config, check https://xtls.github.io/config/outbound.html for help
ConnectionConfig:
  Handshake: 4 # Handshake time limit, Second
  ConnIdle: 10 # Connection idle time limit, Second
  UplinkOnly: 2 # Time limit when the connection downstream is closed, Second
  DownlinkOnly: 4 # Time limit when the connection is closed after the uplink is closed, Second
  BufferSize: 64 # The internal cache size of each connection, kB 
Nodes:
"""
    blocks = ""
    for panel in panels:
        for nid, ntype in panel['nodes']:
            blocks += generate_node_block(panel, nid, ntype)
    
    return header + blocks

def generate_update_script(sub_urls):
    urls_json = json.dumps(sub_urls, ensure_ascii=False, indent=4)
    return f'''#!/usr/bin/env python3
"""
XrayR 寄生节点自动更新脚本 (v3.4 支持 Base64)
用法: python3 /etc/XrayR/update_nodes.py && xrayr restart
"""
import requests, yaml, json, re, hashlib, ipaddress, random, base64

EXCLUDE = ["到期", "流量", "网站", "重置", "剩余", "过期", "官网", "群", "订阅", "套餐", "客服", "TG"]
SUB_URLS = {urls_json}
OUTPUT = "/etc/XrayR/custom_outbound.json"
UA = ["Mozilla/5.0 Chrome/120.0.0.0", "ClashforWindows/0.20.39"]

def is_ip(s):
    try: ipaddress.ip_address(s); return True
    except: return False

def get_sni(p):
    for k in ['sni', 'servername', 'server']:
        v = p.get(k, '')
        if v and not is_ip(v): return v
    return p.get('server', '')

def tag(i, n):
    c = re.sub(r'[^\\w]', '', n)[:10]
    h = hashlib.md5(f"{{i}}{{n}}".encode()).hexdigest()[:6]
    return f"p_{{i}}_{{c}}_{{h}}"

def fetch(url):
    for _ in range(3):
        try:
            r = requests.get(url, headers={{"User-Agent": random.choice(UA)}}, timeout=20)
            if r.ok: return r.text
        except: pass
    return None

def decode_b64(c):
    try:
        p = 4 - len(c) % 4
        if p != 4: c += '=' * p
        return base64.b64decode(c).decode('utf-8')
    except: return None

def parse_uri(line):
    if line.startswith('ss://'):
        try:
            u = line.replace('ss://', '')
            name = "SS"
            if '#' in u: u, name = u.rsplit('#', 1); name = requests.utils.unquote(name)
            if '@' in u:
                ui, sp = u.rsplit('@', 1)
                d = decode_b64(ui) or ui
                m, pw = d.split(':', 1) if ':' in d else (None, None)
                if not m: return None
                sv, pt = sp.split(':')
            else:
                d = decode_b64(u)
                if not d: return None
                mt = re.match(r'(.+?):(.+?)@(.+?):(\\d+)', d)
                if not mt: return None
                m, pw, sv, pt = mt.groups()
            return {{'type': 'ss', 'name': name, 'server': sv, 'port': int(pt), 'cipher': m, 'password': pw}}
        except: return None
    elif line.startswith('vmess://'):
        try:
            d = decode_b64(line.replace('vmess://', ''))
            if not d: return None
            j = json.loads(d)
            return {{'type': 'vmess', 'name': j.get('ps', ''), 'server': j.get('add'), 'port': int(j.get('port', 443)), 'uuid': j.get('id'), 'alterId': int(j.get('aid', 0)), 'network': j.get('net', 'tcp'), 'tls': j.get('tls') == 'tls', 'sni': j.get('sni', j.get('host', '')), 'ws-opts': {{'path': j.get('path', '/'), 'headers': {{'Host': j.get('host', '')}}}} if j.get('net') == 'ws' else {{}}}}
        except: return None
    elif line.startswith('trojan://'):
        try:
            u = line.replace('trojan://', '')
            name = "Trojan"
            if '#' in u: u, name = u.rsplit('#', 1); name = requests.utils.unquote(name)
            pw, rest = u.split('@', 1)
            sp, params = (rest.split('?', 1) + [''])[:2]
            sv, pt = sp.rsplit(':', 1)
            pd = dict(p.split('=', 1) for p in params.split('&') if '=' in p)
            return {{'type': 'trojan', 'name': name, 'server': sv, 'port': int(pt), 'password': pw, 'sni': pd.get('sni', sv), 'network': pd.get('type', 'tcp')}}
        except: return None
    elif line.startswith('vless://'):
        try:
            u = line.replace('vless://', '')
            name = "VLESS"
            if '#' in u: u, name = u.rsplit('#', 1); name = requests.utils.unquote(name)
            uid, rest = u.split('@', 1)
            sp, params = (rest.split('?', 1) + [''])[:2]
            sv, pt = sp.rsplit(':', 1)
            pd = dict(p.split('=', 1) for p in params.split('&') if '=' in p)
            n = {{'type': 'vless', 'name': name, 'server': sv, 'port': int(pt), 'uuid': uid, 'network': pd.get('type', 'tcp'), 'tls': pd.get('security') in ['tls', 'reality'], 'sni': pd.get('sni', ''), 'flow': pd.get('flow', '')}}
            if pd.get('security') == 'reality': n['reality-opts'] = {{'public-key': pd.get('pbk', ''), 'short-id': pd.get('sid', ''), 'spider-x': pd.get('spx', '/')}}
            return n
        except: return None
    return None

def parse_sub(content):
    content = content.strip()
    if 'proxies:' in content[:500]:
        try:
            d = yaml.safe_load(content)
            if d and 'proxies' in d: return d['proxies']
        except: pass
    decoded = decode_b64(content)
    if decoded: content = decoded
    proxies = []
    for line in content.split('\\n'):
        line = line.strip()
        if not line or line.startswith(('hysteria', 'tuic', 'hy2')): continue
        n = parse_uri(line)
        if n: proxies.append(n)
    if proxies: return proxies
    try:
        d = yaml.safe_load(content)
        if d and 'proxies' in d: return d['proxies']
    except: pass
    return []

def parse(p, i):
    t = p.get('type', '').lower()
    tg = tag(i, p.get('name', ''))
    sni = get_sni(p)
    net = p.get('network', 'tcp')
    
    if t == 'ss':
        if p.get('plugin'): return None
        return {{"tag": tg, "protocol": "shadowsocks", "settings": {{"servers": [{{"address": p['server'], "port": int(p['port']), "method": p['cipher'], "password": str(p['password'])}}]}}}}
    elif t == 'trojan':
        n = {{"tag": tg, "protocol": "trojan", "settings": {{"servers": [{{"address": p['server'], "port": int(p['port']), "password": str(p['password'])}}]}}, "streamSettings": {{"network": net, "security": "tls", "tlsSettings": {{"serverName": sni, "allowInsecure": p.get('skip-cert-verify', False)}}}}}}
        if net == 'ws':
            ws = p.get('ws-opts', {{}})
            hdrs = ws.get('headers', {{}})
            if 'Host' not in hdrs and sni: hdrs['Host'] = sni
            n["streamSettings"]["wsSettings"] = {{"path": ws.get('path', '/'), "headers": hdrs}}
        return n
    elif t == 'vmess':
        n = {{"tag": tg, "protocol": "vmess", "settings": {{"vnext": [{{"address": p['server'], "port": int(p['port']), "users": [{{"id": p['uuid'], "alterId": int(p.get('alterId', 0)), "security": "auto"}}]}}]}}, "streamSettings": {{"network": net, "security": "tls" if p.get('tls') else "none"}}}}
        if p.get('tls'): n["streamSettings"]["tlsSettings"] = {{"serverName": sni, "allowInsecure": p.get('skip-cert-verify', False)}}
        if net == 'ws':
            ws = p.get('ws-opts', {{}})
            hdrs = ws.get('headers', {{}})
            if 'Host' not in hdrs and sni and p.get('tls'): hdrs['Host'] = sni
            n["streamSettings"]["wsSettings"] = {{"path": ws.get('path', '/'), "headers": hdrs}}
        return n
    elif t == 'vless':
        n = {{"tag": tg, "protocol": "vless", "settings": {{"vnext": [{{"address": p['server'], "port": int(p['port']), "users": [{{"id": p['uuid'], "encryption": "none", "flow": p.get('flow', '')}}]}}]}}, "streamSettings": {{"network": net, "security": "none"}}}}
        reality = p.get('reality-opts', {{}})
        if reality:
            n["streamSettings"]["security"] = "reality"
            n["streamSettings"]["realitySettings"] = {{"serverName": p.get('sni', ''), "fingerprint": p.get('client-fingerprint', 'chrome'), "publicKey": reality.get('public-key', ''), "shortId": reality.get('short-id', ''), "spiderX": reality.get('spider-x', '/')}}
        elif p.get('tls'):
            n["streamSettings"]["security"] = "tls"
            n["streamSettings"]["tlsSettings"] = {{"serverName": sni, "allowInsecure": p.get('skip-cert-verify', False)}}
        if net == 'ws':
            ws = p.get('ws-opts', {{}})
            hdrs = ws.get('headers', {{}})
            if 'Host' not in hdrs and sni: hdrs['Host'] = sni
            n["streamSettings"]["wsSettings"] = {{"path": ws.get('path', '/'), "headers": hdrs}}
        return n
    return None

def main():
    nodes = []
    for ui, url in enumerate(SUB_URLS):
        c = fetch(url)
        if not c: continue
        proxies = parse_sub(c)
        for pi, p in enumerate(proxies):
            if any(k in p.get('name', '') for k in EXCLUDE): continue
            n = parse(p, f"{{ui}}_{{pi}}")
            if n: nodes.append(n)
    
    if not nodes: print("ERROR: No nodes"); return 1
    
    tags = [n['tag'] for n in nodes]
    nodes.append({{"tag": "direct", "protocol": "freedom", "settings": {{}}}})
    nodes.append({{"tag": "block", "protocol": "blackhole", "settings": {{"response": {{"type": "http"}}}}}})
    
    cfg = {{
        "outbounds": nodes,
        "routing": {{
            "domainStrategy": "IPIfNonMatch",
            "rules": [
                {{"type": "field", "outboundTag": "block", "domain": ["geosite:category-ads-all"]}},
                {{"type": "field", "outboundTag": "direct", "ip": ["geoip:private", "geoip:cn"]}},
                {{"type": "field", "outboundTag": "direct", "domain": ["geosite:cn"]}},
                {{"type": "field", "network": "tcp,udp", "balancerTag": "lb"}}
            ],
            "balancers": [{{"tag": "lb", "selector": tags, "strategy": {{"type": "random"}}, "fallbackTag": "direct"}}]
        }}
    }}
    
    with open(OUTPUT, 'w') as f: json.dump(cfg, f, indent=2, ensure_ascii=False)
    print(f"OK: {{len(tags)}} nodes updated")
    return 0

if __name__ == "__main__": exit(main())
'''


# ==================== 部署清理 ====================

def deploy_files(files_to_deploy):
    print(f"\n{YELLOW}是否自动部署到 {XRAYR_PATH}?{PLAIN}")
    print(f"  1. 是 (需要 root 权限)")
    print(f"  2. 否 (保留在当前目录)")
    choice = get_input("选择", "2")
    
    if choice != "1":
        print(f"{CYAN}文件保留在当前目录，请手动上传到服务器{PLAIN}")
        return False
    
    try:
        if not os.path.exists(XRAYR_PATH):
            os.makedirs(XRAYR_PATH, exist_ok=True)
            print(f"{GREEN}✓ 创建目录 {XRAYR_PATH}{PLAIN}")
        
        for f in files_to_deploy:
            if os.path.exists(f):
                dest = os.path.join(XRAYR_PATH, f)
                shutil.copy2(f, dest)
                print(f"{GREEN}✓ 部署 {f} -> {dest}{PLAIN}")
        
        print(f"\n{YELLOW}是否清理当前目录的生成文件?{PLAIN}")
        clean = get_input("清理 (y/n)", "y")
        if clean.lower() == 'y':
            for f in files_to_deploy:
                if os.path.exists(f):
                    os.remove(f)
                    print(f"{CYAN}✓ 已删除 {f}{PLAIN}")
        return True
    except PermissionError:
        print(f"{RED}❌ 权限不足，请使用 sudo 运行或手动部署{PLAIN}")
        return False
    except Exception as e:
        print(f"{RED}❌ 部署失败: {e}{PLAIN}")
        return False


# ==================== 交互函数 ====================

def select_node_type():
    print(f"    {CYAN}NodeType:{PLAIN} 1.V2ray 2.Trojan 3.Shadowsocks 4.Shadowsocks-Plugin")
    c = get_input("    选择", "1")
    return NODE_TYPES.get(c, 'V2ray')

def select_cert_mode():
    print(f"  {CYAN}证书模式:{PLAIN}")
    print(f"    0. none (无TLS/面板不需要)")
    print(f"    1. file (已有证书文件)")
    print(f"    2. http (自动申请-HTTP验证)")
    print(f"    3. dns  (自动申请-DNS验证)")
    c = get_input("  选择", "0")
    modes = {'0': 'none', '1': 'file', '2': 'http', '3': 'dns'}
    return modes.get(c, 'none')

def input_panel(fixed_api_host=None, fixed_api_key=None, fixed_panel_type=None):
    """输入单个面板配置"""
    print(f"\n  {CYAN}--- 面板配置 ---{PLAIN}")
    
    # 如果是单面板模式，使用固定的 ApiHost 和 ApiKey
    if fixed_api_host and fixed_api_key:
        api_host = fixed_api_host
        api_key = fixed_api_key
        panel_type = fixed_panel_type
        print(f"  面板地址: {api_host}")
        print(f"  面板类型: {panel_type}")
    else:
        api_host = get_input("  面板地址 (含http)", "https://")
        if not api_host.startswith('http'):
            api_host = 'https://' + api_host
        
        api_key = get_input("  面板 API Key")
        
        print(f"  {CYAN}面板类型:{PLAIN} ", end="")
        for i, pt in enumerate(PANEL_TYPES):
            print(f"{i+1}.{pt} ", end="")
        print()
        pt_choice = get_input("  选择", "1")
        panel_type = PANEL_TYPES[int(pt_choice)-1] if pt_choice.isdigit() and 1 <= int(pt_choice) <= len(PANEL_TYPES) else "NewV2board"
    
    # 节点配置
    print(f"\n  {CYAN}添加节点 (输入 n 结束):{PLAIN}")
    nodes = []
    while True:
        nid = input("  NodeID: ").strip()
        if nid.lower() == 'n':
            break
        if nid.isdigit():
            ntype = select_node_type()
            nodes.append((int(nid), ntype))
            print(f"  {GREEN}✓ NodeID={nid}, Type={ntype}{PLAIN}\n")
        else:
            print(f"  {RED}请输入数字!{PLAIN}")
    
    if not nodes:
        print(f"  {RED}⚠ 未添加节点，跳过{PLAIN}")
        return None
    
    return {
        'api_host': api_host,
        'api_key': api_key,
        'panel_type': panel_type,
        'cert_mode': 'none',
        'cert_domain': '',
        'dns_env': None,
        'nodes': nodes
    }


# ==================== 主程序 ====================

def main():
    print(f"{BLUE}{'='*60}{PLAIN}")
    print(f"{BLUE}   XrayR 寄生模式配置生成器 v3.5 (Linux虚拟机版)          {PLAIN}")
    print(f"{BLUE}   单/多面板 | Base64支持 | 官方格式 | 自动部署          {PLAIN}")
    print(f"{BLUE}{'='*60}{PLAIN}")

    # 1. 选择面板模式
    print(f"\n{YELLOW}[1/4] 面板模式{PLAIN}")
    print(f"  1. 单面板 (一个 ApiHost/ApiKey，多个 NodeID)")
    print(f"  2. 多面板 (多个不同的面板)")
    panel_mode = get_input("选择", "1")
    
    panels = []
    
    if panel_mode == "1":
        # 单面板模式：先输入固定的 ApiHost/ApiKey/面板类型
        print(f"\n{CYAN}=== 单面板配置 ==={PLAIN}")
        api_host = get_input("面板地址 (含http)", "https://")
        if not api_host.startswith('http'):
            api_host = 'https://' + api_host
        api_key = get_input("面板 API Key")
        
        print(f"{CYAN}面板类型:{PLAIN} ", end="")
        for i, pt in enumerate(PANEL_TYPES):
            print(f"{i+1}.{pt} ", end="")
        print()
        pt_choice = get_input("选择", "1")
        panel_type = PANEL_TYPES[int(pt_choice)-1] if pt_choice.isdigit() and 1 <= int(pt_choice) <= len(PANEL_TYPES) else "NewV2board"
        
        # 输入节点
        print(f"\n{CYAN}添加节点 (输入 n 结束):{PLAIN}")
        nodes = []
        while True:
            nid = input("NodeID: ").strip()
            if nid.lower() == 'n':
                break
            if nid.isdigit():
                ntype = select_node_type()
                nodes.append((int(nid), ntype))
                print(f"{GREEN}✓ NodeID={nid}, Type={ntype}{PLAIN}\n")
            else:
                print(f"{RED}请输入数字!{PLAIN}")
        
        if nodes:
            panels.append({
                'api_host': api_host,
                'api_key': api_key,
                'panel_type': panel_type,
                'cert_mode': 'none',
                'cert_domain': '',
                'dns_env': None,
                'nodes': nodes
            })
    else:
        # 多面板模式
        print(f"\n{YELLOW}多面板配置 (输入 n 结束添加){PLAIN}")
        panel_idx = 1
        
        while True:
            print(f"\n{CYAN}=== 面板 #{panel_idx} ==={PLAIN}")
            add_more = get_input("添加面板? (y/n)", "y")
            if add_more.lower() == 'n':
                break
            
            panel = input_panel()
            if panel:
                panels.append(panel)
                print(f"{GREEN}✓ 面板 #{panel_idx} 已添加 ({len(panel['nodes'])} 个节点){PLAIN}")
                panel_idx += 1
    
    if not panels:
        print(f"{RED}❌ 至少需要一个面板!{PLAIN}")
        return
    
    # 统计总节点数
    total_panel_nodes = sum(len(p['nodes']) for p in panels)
    print(f"\n{GREEN}共 {len(panels)} 个面板, {total_panel_nodes} 个节点{PLAIN}")

    # 2. 订阅源
    print(f"\n{YELLOW}[2/4] 订阅源 (支持 Clash YAML / Base64 / URI){PLAIN}")
    print(f"  {CYAN}输入 n 结束{PLAIN}")
    sub_urls = []
    while True:
        url = input("订阅链接: ").strip()
        if url.lower() == 'n':
            break
        if url.startswith('http'):
            sub_urls.append(url)
            print(f"{GREEN}✓ 已添加{PLAIN}")
        else:
            print(f"{RED}无效链接!{PLAIN}")
    
    if not sub_urls:
        print(f"{RED}❌ 至少需要一个订阅!{PLAIN}")
        return

    # 3. 高级选项
    print(f"\n{YELLOW}[3/4] 高级选项{PLAIN}")
    outbound_path = get_input("custom_outbound.json 路径", "/etc/XrayR/custom_outbound.json")

    # 4. 抓取节点
    print(f"\n{YELLOW}[4/4] 抓取寄生节点...{PLAIN}")
    all_nodes = []
    total_stats = {"total": 0, "valid": 0, "skipped": 0, "incompatible": 0}
    proto_all = {}
    format_stats = {"clash": 0, "uri": 0, "unknown": 0}
    
    for idx, url in enumerate(sub_urls):
        print(f"  [{idx+1}/{len(sub_urls)}] 处理中...")
        content = fetch_sub(url)
        if not content:
            continue
        
        proxies, fmt = parse_subscription(content)
        format_stats[fmt] = format_stats.get(fmt, 0) + 1
        
        if not proxies:
            print(f"  {RED}✗ 无法解析订阅{PLAIN}")
            continue
        
        total_stats['total'] += len(proxies)
        parsed, skipped, incompat, proto = parse_proxies(proxies, idx)
        all_nodes.extend(parsed)
        total_stats['valid'] += len(parsed)
        total_stats['skipped'] += skipped
        total_stats['incompatible'] += incompat
        
        for k, v in proto.items():
            proto_all[k] = proto_all.get(k, 0) + v
        
        print(f"  {GREEN}✓ {len(parsed)} 节点 [{fmt}] (跳过 {skipped}, 不兼容 {incompat}){PLAIN}")

    if not all_nodes:
        print(f"{RED}❌ 未获取到有效节点!{PLAIN}")
        return

    # 5. 生成文件
    print(f"\n{YELLOW}生成配置文件...{PLAIN}")
    files_generated = []
    
    # custom_outbound.json
    outbound_cfg = generate_outbound_config(all_nodes.copy())
    with open("custom_outbound.json", 'w', encoding='utf-8') as f:
        json.dump(outbound_cfg, f, indent=2, ensure_ascii=False)
    print(f"{GREEN}✓ custom_outbound.json{PLAIN}")
    files_generated.append("custom_outbound.json")
    
    # route.json
    route_cfg = generate_route_config()
    with open("route.json", 'w', encoding='utf-8') as f:
        json.dump(route_cfg, f, indent=2, ensure_ascii=False)
    print(f"{GREEN}✓ route.json{PLAIN}")
    files_generated.append("route.json")
    
    # dns.json
    dns_cfg = generate_dns_config()
    with open("dns.json", 'w', encoding='utf-8') as f:
        json.dump(dns_cfg, f, indent=2)
    print(f"{GREEN}✓ dns.json{PLAIN}")
    files_generated.append("dns.json")
    
    # config.yml (多面板版)
    config_yml = generate_config_yml_multi(panels, outbound_path)
    with open("config.yml", 'w', encoding='utf-8') as f:
        f.write(config_yml)
    print(f"{GREEN}✓ config.yml{PLAIN}")
    files_generated.append("config.yml")
    
    # update_nodes.py
    update_script = generate_update_script(sub_urls)
    with open("update_nodes.py", 'w', encoding='utf-8') as f:
        f.write(update_script)
    print(f"{GREEN}✓ update_nodes.py{PLAIN}")
    files_generated.append("update_nodes.py")
    
    # sub_urls.txt
    with open("sub_urls.txt", 'w', encoding='utf-8') as f:
        f.write('\n'.join(sub_urls))
    print(f"{GREEN}✓ sub_urls.txt{PLAIN}")
    files_generated.append("sub_urls.txt")

    # 6. 报告
    print(f"\n{GREEN}{'='*60}{PLAIN}")
    print(f"{GREEN}   生成完毕!{PLAIN}")
    print(f"{GREEN}{'='*60}{PLAIN}")
    
    print(f"\n{CYAN}寄生节点统计:{PLAIN}")
    print(f"  总计: {total_stats['total']} | 有效: {total_stats['valid']} | 跳过: {total_stats['skipped']} | 不兼容: {total_stats['incompatible']}")
    print(f"  订阅格式: Clash={format_stats.get('clash', 0)}, URI/Base64={format_stats.get('uri', 0)}")
    print(f"  协议分布:")
    for p, c in proto_all.items():
        print(f"    - {p}: {c}")
    
    print(f"\n{CYAN}面板配置 ({len(panels)} 个面板):{PLAIN}")
    for i, panel in enumerate(panels):
        print(f"  面板 #{i+1}: {panel['api_host']}")
        print(f"    类型: {panel['panel_type']}, 证书: {panel['cert_mode']}")
        print(f"    节点: ", end="")
        for nid, ntype in panel['nodes']:
            print(f"[{nid}:{ntype}] ", end="")
        print()

    # 7. 部署选项
    deployed = deploy_files(files_generated)
    
    if not deployed:
        print(f"\n{YELLOW}手动部署步骤:{PLAIN}")
        print(f"  1. 上传到 /etc/XrayR/")
        for f in files_generated:
            print(f"     - {f}")
    
    print(f"\n{YELLOW}启动命令:{PLAIN}")
    print(f"  xrayr restart")
    print(f"\n{YELLOW}定时更新:{PLAIN}")
    print(f"  crontab -e")
    print(f"  0 */4 * * * python3 /etc/XrayR/update_nodes.py && xrayr restart")

if __name__ == "__main__":
    main()
