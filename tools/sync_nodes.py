#!/usr/bin/env python3
"""
NX-Proxy 配置同步工具 (纯 Python 标准库，零外部依赖)
功能:
  1. 自动检测本机局域网 IP 及 Clash / Mihomo / v2rayN / sing-box 的 SOCKS5 端口
  2. 解析 Clash/Mihomo YAML 配置文件或 Base64/URI 机场订阅中的 SS (AEAD) / SOCKS5 节点
  3. 自动生成并导出 Nintendo Switch SD 卡用的 config.ini (sdmc:/config/nx-proxy/config.ini)

用法示例:
  python sync_nodes.py --detect-local --out ../config/config.ini
  python sync_nodes.py --detect-local --clash-yaml "C:/Users/xxx/.config/clash/profile.yaml" --out F:/config/nx-proxy/config.ini
  python sync_nodes.py --uri "ss://Y2hhY2hhMjAtaWV0Zi1wb2x5MTMwNTpwYXNz@jp.example.com:443#JP-Nextendo" --out ../config/config.ini
  python sync_nodes.py --sub-file sub.txt --out ../config/config.ini
"""

import argparse
import base64
import os
import re
import socket
import sys
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import List, Optional

SUPPORTED_SS_METHODS = {
    "chacha20-ietf-poly1305",
    "aes-256-gcm",
    "aes-128-gcm",
}

COMMON_LOCAL_PORTS = [
    ("pc_clash",   7890),
    ("pc_mihomo",  7897),
    ("pc_v2rayn",  10808),
    ("pc_singbox", 1080),
    ("pc_nekoray", 2080),
]


@dataclass
class Profile:
    name: str
    ptype: str  # "socks5" or "ss"
    host: str
    port: int
    username: str = ""
    password: str = ""
    method: str = "chacha20-ietf-poly1305"


def sanitize_profile_name(raw: str, fallback: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_\-]", "_", raw.strip())
    cleaned = re.sub(r"_+", "_", cleaned).strip("_")
    if not cleaned:
        cleaned = fallback
    return cleaned[:28]


def get_local_lan_ip() -> Optional[str]:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("8.8.8.8", 80))
            ip = s.getsockname()[0]
            if ip and not ip.startswith("127."):
                return ip
    except OSError:
        pass
    try:
        ip = socket.gethostbyname(socket.gethostname())
        if ip and not ip.startswith("127."):
            return ip
    except OSError:
        pass
    return None


def probe_socks5_port(host: str, port: int, timeout: float = 0.6) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            s.settimeout(timeout)
            s.sendall(b"\x05\x01\x00")
            resp = s.recv(2)
            return len(resp) == 2 and resp[0] == 0x05
    except OSError:
        return False


def detect_local_proxies() -> List[Profile]:
    lan_ip = get_local_lan_ip()
    if not lan_ip:
        print("[!] 无法自动获取本机局域网 IP，跳过本地客户端检测")
        return []

    found: List[Profile] = []
    print(f"[*] 检测到本机局域网 IP: {lan_ip}，正在扫描常见代理端口...")
    for label, port in COMMON_LOCAL_PORTS:
        if probe_socks5_port(lan_ip, port):
            print(f"    [+] 发现可用局域网 SOCKS5: {lan_ip}:{port} ({label})")
            found.append(Profile(name=label, ptype="socks5", host=lan_ip, port=port))
        elif probe_socks5_port("127.0.0.1", port):
            print(f"    [!] 端口 {port} 仅监听在 127.0.0.1 ({label})，请在代理软件中开启「允许局域网连接 (Allow LAN)」!")
    return found


def b64_decode_padded(data: str) -> bytes:
    s = data.strip().replace("-", "+").replace("_", "/")
    pad = len(s) % 4
    if pad:
        s += "=" * (4 - pad)
    return base64.b64decode(s)


def parse_ss_uri(uri: str, idx: int) -> Optional[Profile]:
    if not uri.startswith("ss://"):
        return None
    body = uri[5:]
    remark = ""
    if "#" in body:
        body, frag = body.split("#", 1)
        remark = urllib.parse.unquote(frag)
    if "?" in body:
        body = body.split("?", 1)[0]

    method = ""
    password = ""
    host = ""
    port = 0

    if "@" in body:
        # SIP002: base64(method:password)@host:port
        userinfo, hostport = body.rsplit("@", 1)
        try:
            decoded = b64_decode_padded(userinfo).decode("utf-8", errors="ignore")
        except Exception:
            decoded = urllib.parse.unquote(userinfo)
        if ":" not in decoded:
            return None
        method, password = decoded.split(":", 1)
        if ":" not in hostport:
            return None
        host, port_s = hostport.rsplit(":", 1)
        host = host.strip("[]")
        port = int(port_s)
    else:
        # Legacy: base64(method:password@host:port)
        try:
            decoded = b64_decode_padded(body).decode("utf-8", errors="ignore")
        except Exception:
            return None
        if "@" not in decoded or ":" not in decoded:
            return None
        cred, hostport = decoded.rsplit("@", 1)
        if ":" not in cred or ":" not in hostport:
            return None
        method, password = cred.split(":", 1)
        host, port_s = hostport.rsplit(":", 1)
        host = host.strip("[]")
        port = int(port_s)

    method_l = method.strip().lower()
    if method_l not in SUPPORTED_SS_METHODS:
        return None
    name = sanitize_profile_name(remark, f"ss_{idx}")
    return Profile(name=name, ptype="ss", host=host, port=port, password=password, method=method_l)


def parse_socks5_uri(uri: str, idx: int) -> Optional[Profile]:
    if not (uri.startswith("socks5://") or uri.startswith("socks://")):
        return None
    parsed = urllib.parse.urlparse(uri)
    if not parsed.hostname or not parsed.port:
        return None
    remark = urllib.parse.unquote(parsed.fragment) if parsed.fragment else f"s5_{idx}"
    name = sanitize_profile_name(remark, f"s5_{idx}")
    return Profile(
        name=name,
        ptype="socks5",
        host=parsed.hostname,
        port=parsed.port,
        username=urllib.parse.unquote(parsed.username or ""),
        password=urllib.parse.unquote(parsed.password or ""),
    )


def parse_uri_lines(text: str) -> List[Profile]:
    raw = text.strip()
    if "://" not in raw:
        try:
            raw = b64_decode_padded(raw).decode("utf-8", errors="ignore")
        except Exception:
            pass
    profiles: List[Profile] = []
    for idx, line in enumerate(raw.splitlines(), start=1):
        line = line.strip()
        if not line:
            continue
        p = parse_ss_uri(line, idx) or parse_socks5_uri(line, idx)
        if p:
            profiles.append(p)
    return profiles


def parse_clash_yaml_minimal(yaml_text: str) -> List[Profile]:
    """轻量 Clash/Mihomo YAML proxies 解析器（无需 PyYAML）"""
    profiles: List[Profile] = []
    in_proxies = False
    cur: dict = {}

    def flush():
        if not cur:
            return
        ptype = str(cur.get("type", "")).lower()
        name = sanitize_profile_name(str(cur.get("name", "")), f"node_{len(profiles)+1}")
        server = str(cur.get("server", "")).strip()
        try:
            port = int(cur.get("port", 0))
        except ValueError:
            port = 0
        if not server or port <= 0 or port > 65535:
            return
        if ptype == "ss":
            cipher = str(cur.get("cipher", "")).strip().lower()
            password = str(cur.get("password", ""))
            # Skip nodes requiring external SIP003 plugins (obfs/v2ray-plugin)
            if cur.get("plugin"):
                return
            if cipher in SUPPORTED_SS_METHODS:
                profiles.append(Profile(name=name, ptype="ss", host=server, port=port, password=password, method=cipher))
        elif ptype == "socks5":
            profiles.append(Profile(
                name=name,
                ptype="socks5",
                host=server,
                port=port,
                username=str(cur.get("username", "")),
                password=str(cur.get("password", "")),
            ))

    for raw_line in yaml_text.splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if not raw_line.startswith(" ") and not raw_line.startswith("\t"):
            if stripped.startswith("proxies:"):
                in_proxies = True
                cur = {}
            else:
                if in_proxies:
                    flush()
                    cur = {}
                in_proxies = False
            continue

        if not in_proxies:
            continue

        # Handle inline JSON/flow style: - {name: JP, type: ss, server: ..., port: 443, cipher: ..., password: ...}
        if stripped.startswith("- {") and stripped.endswith("}"):
            flush()
            cur = {}
            inner = stripped[3:-1]
            for kv in re.finditer(r"([A-Za-z0-9_\-]+)\s*:\s*(?:'([^']*)'|\"([^\"]*)\"|([^,}]*))", inner):
                k = kv.group(1).strip()
                v = next((g for g in kv.groups()[1:] if g is not None), "").strip()
                cur[k] = v
            flush()
            cur = {}
            continue

        if stripped.startswith("- "):
            flush()
            cur = {}
            stripped = stripped[2:].strip()

        if ":" in stripped:
            k, v = stripped.split(":", 1)
            k = k.strip()
            v = v.strip()
            if (v.startswith("'") and v.endswith("'")) or (v.startswith('"') and v.endswith('"')):
                v = v[1:-1]
            cur[k] = v

    if in_proxies:
        flush()
    return profiles


def deduplicate_profiles(items: List[Profile], limit: int = 16) -> List[Profile]:
    seen_names = set()
    result: List[Profile] = []
    for p in items:
        if len(result) >= limit:
            break
        base = p.name
        cand = base
        suffix = 2
        while cand.lower() in seen_names:
            cand = f"{base[:24]}_{suffix}"
            suffix += 1
        seen_names.add(cand.lower())
        p.name = cand
        result.append(p)
    return result


def render_config_ini(profiles: List[Profile], scope: str, include_titles: str) -> str:
    active = profiles[0].name if profiles else "pc_clash"
    lines = [
        "# Generated by NX-Proxy sync_nodes.py",
        "# Copy to: sdmc:/config/nx-proxy/config.ini",
        "",
        "[global]",
        "enabled = 1",
        f"active_profile = {active}",
        f"mitm_scope = {scope}",
        "udp_enabled = 1",
        "udp_session_timeout_sec = 180",
        "connect_timeout_ms = 5000",
        "bypass_lan = 1",
        "log_level = 1",
        f"include_titles = {include_titles}",
        "exclude_titles =",
        "",
    ]

    for p in profiles:
        lines.append(f"[profile.{p.name}]")
        lines.append(f"type = {p.ptype}")
        lines.append(f"host = {p.host}")
        lines.append(f"port = {p.port}")
        if p.ptype == "socks5":
            lines.append(f"username = {p.username}")
            lines.append(f"password = {p.password}")
        else:
            lines.append(f"method = {p.method}")
            lines.append(f"password = {p.password}")
        lines.append("")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description="NX-Proxy Switch 配置生成与订阅同步工具")
    parser.add_argument("--detect-local", action="store_true", help="扫描本机 Clash/Mihomo/v2rayN/sing-box 局域网端口")
    parser.add_argument("--clash-yaml", help="Clash / Mihomo 配置文件路径 (.yaml)")
    parser.add_argument("--sub-file", help="本地机场订阅文本文件 (Base64 或每行 ss:// / socks5://)")
    parser.add_argument("--sub-url", help="在线机场订阅 URL (提取其中的 SS AEAD / SOCKS5 节点)")
    parser.add_argument("--uri", action="append", default=[], help="手动添加单条 ss:// 或 socks5:// 链接（可多次传入）")
    parser.add_argument("--add-hotspot", action="store_true", help="附加手机热点预设模板 (Android 192.168.43.1:7890 / iOS 172.20.10.1:1082)")
    parser.add_argument("--scope", default="games_and_ssl", choices=["games", "games_and_ssl", "all_safe"], help="MITM 拦截范围")
    parser.add_argument("--include-titles", default="", help="仅拦截指定 TitleID（逗号分隔，留空为全部游戏）")
    parser.add_argument("--out", default="config.ini", help="输出 config.ini 路径（可直接填 SD 卡盘符路径）")
    args = parser.parse_args()

    profiles: List[Profile] = []

    if args.detect_local:
        profiles.extend(detect_local_proxies())

    if args.add_hotspot:
        profiles.append(Profile(name="android_hotspot", ptype="socks5", host="192.168.43.1", port=7890))
        profiles.append(Profile(name="ios_hotspot", ptype="socks5", host="172.20.10.1", port=1082))

    if args.clash_yaml:
        with open(args.clash_yaml, "r", encoding="utf-8") as f:
            yaml_nodes = parse_clash_yaml_minimal(f.read())
        print(f"[+] 从 Clash YAML 提取到 {len(yaml_nodes)} 个兼容直连节点 (SS-AEAD / SOCKS5)")
        profiles.extend(yaml_nodes)

    if args.sub_file:
        with open(args.sub_file, "r", encoding="utf-8") as f:
            sub_nodes = parse_uri_lines(f.read())
        print(f"[+] 从订阅文件提取到 {len(sub_nodes)} 个兼容直连节点")
        profiles.extend(sub_nodes)

    if args.sub_url:
        req = urllib.request.Request(args.sub_url, headers={"User-Agent": "Clash/1.18"})
        with urllib.request.urlopen(req, timeout=15) as resp:
            body = resp.read().decode("utf-8", errors="ignore")
        if "proxies:" in body:
            url_nodes = parse_clash_yaml_minimal(body)
        else:
            url_nodes = parse_uri_lines(body)
        print(f"[+] 从订阅 URL 提取到 {len(url_nodes)} 个兼容直连节点")
        profiles.extend(url_nodes)

    for idx, u in enumerate(args.uri, start=1):
        p = parse_ss_uri(u, idx) or parse_socks5_uri(u, idx)
        if p:
            profiles.append(p)
        else:
            print(f"[!] 忽略不兼容的 URI: {u[:48]}...")

    if not profiles:
        lan_ip = get_local_lan_ip() or "192.168.1.100"
        print("[!] 未提供或检测到任何节点，将写入默认模板 (请自行修改 host/port 或加上 --detect-local)")
        profiles.append(Profile(name="pc_clash", ptype="socks5", host=lan_ip, port=7890))

    profiles = deduplicate_profiles(profiles, limit=16)
    content = render_config_ini(profiles, args.scope, args.include_titles)

    out_dir = os.path.dirname(os.path.abspath(args.out))
    if out_dir:
        os.makedirs(out_dir, exist_ok=True)
    with open(args.out, "w", encoding="utf-8", newline="\n") as f:
        f.write(content)

    print(f"\n[OK] 已写入 {len(profiles)} 个节点到: {args.out}")
    print("     请确保复制到 SD 卡路径: sdmc:/config/nx-proxy/config.ini")
    return 0


if __name__ == "__main__":
    sys.exit(main())
