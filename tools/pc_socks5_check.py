#!/usr/bin/env python3
"""
NX-Proxy 电脑/手机梯子 SOCKS5 UDP ASSOCIATE & Full-Cone NAT 预检工具
在把 NSL 连到你的梯子之前，先在电脑上运行本脚本检测：
  1. 代理端口是否已开启「允许局域网连接 (Allow LAN)」
  2. 代理是否支持 RFC 1928 UDP ASSOCIATE
  3. 上游节点是否能通过 UDP 连通 STUN 服务器（检查外网映射 IP:Port 与 RTT，并对比两次不同 STUN 服务器映射端口是否一致 -> 判断 Full-Cone NAT！）

用法示例:
  python pc_socks5_check.py --host 192.168.1.100 --port 7890
"""

import argparse
import os
import socket
import struct
import sys
import time
from typing import Optional, Tuple

STUN_SERVERS = [
    ("stun.cloudflare.com", 3478),
    ("stun.l.google.com",   19302),
]


def build_stun_binding_request() -> Tuple[bytes, bytes]:
    tx_id = os.urandom(12)
    # RFC 5389: Type=0x0001 (Binding Request), Len=0, Magic Cookie=0x2112A442, TxID(12B)
    pkt = struct.pack("!HHI", 0x0001, 0x0000, 0x2112A442) + tx_id
    return pkt, tx_id


def parse_stun_mapped_addr(pkt: bytes, expected_tx: bytes) -> Optional[Tuple[str, int]]:
    if len(pkt) < 20:
        return None
    msg_type, msg_len, magic = struct.unpack("!HHI", pkt[:8])
    if msg_type != 0x0101 or magic != 0x2112A442 or pkt[8:20] != expected_tx:
        return None

    pos = 20
    end = min(len(pkt), 20 + msg_len)
    while pos + 4 <= end:
        attr_type, attr_len = struct.unpack("!HH", pkt[pos:pos + 4])
        pos += 4
        if pos + attr_len > end:
            break
        val = pkt[pos:pos + attr_len]
        if attr_type == 0x0020 and attr_len >= 8:  # XOR-MAPPED-ADDRESS
            family = val[1]
            if family == 0x01:
                xport = struct.unpack("!H", val[2:4])[0] ^ 0x2112
                xip = struct.unpack("!I", val[4:8])[0] ^ 0x2112A442
                ip_str = socket.inet_ntoa(struct.pack("!I", xip))
                return ip_str, xport
        elif attr_type == 0x0001 and attr_len >= 8:  # MAPPED-ADDRESS
            family = val[1]
            if family == 0x01:
                port = struct.unpack("!H", val[2:4])[0]
                ip_str = socket.inet_ntoa(val[4:8])
                return ip_str, port
        pos += (attr_len + 3) & ~3
    return None


def recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("Unexpected EOF from proxy")
        buf.extend(chunk)
    return bytes(buf)


def socks5_udp_associate(host: str, port: int, user: str, password: str, timeout: float = 5.0):
    ctrl = socket.create_connection((host, port), timeout=timeout)
    ctrl.settimeout(timeout)

    if user:
        ctrl.sendall(b"\x05\x02\x00\x02")
    else:
        ctrl.sendall(b"\x05\x01\x00")
    resp = recv_exact(ctrl, 2)
    if resp[0] != 0x05 or resp[1] == 0xFF:
        raise RuntimeError("SOCKS5 握手被拒绝")
    if resp[1] == 0x02:
        u_b, p_b = user.encode(), password.encode()
        ctrl.sendall(bytes([1, len(u_b)]) + u_b + bytes([len(p_b)]) + p_b)
        aresp = recv_exact(ctrl, 2)
        if aresp[1] != 0x00:
            raise RuntimeError("SOCKS5 账号密码认证失败")

    # Send UDP ASSOCIATE 0.0.0.0:0
    ctrl.sendall(b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00")
    hdr = recv_exact(ctrl, 4)
    if hdr[0] != 0x05 or hdr[1] != 0x00:
        raise RuntimeError(f"SOCKS5 服务器拒绝 UDP ASSOCIATE (REP=0x{hdr[1]:02x})，请检查代理是否开启 UDP 转发！")

    if hdr[3] == 0x01:
        bnd = recv_exact(ctrl, 6)
        bnd_ip = socket.inet_ntoa(bnd[:4])
        bnd_port = struct.unpack("!H", bnd[4:6])[0]
    elif hdr[3] == 0x03:
        dlen = recv_exact(ctrl, 1)[0]
        dbuf = recv_exact(ctrl, dlen + 2)
        bnd_ip = host
        bnd_port = struct.unpack("!H", dbuf[dlen:dlen + 2])[0]
    else:
        raise RuntimeError("不支持的 BND.ADDR 类型")

    if bnd_ip in ("0.0.0.0", "127.0.0.1"):
        bnd_ip = host
    return ctrl, bnd_ip, bnd_port


def test_stun_via_relay(udp_sock: socket.socket, relay: Tuple[str, int], stun_host: str, stun_port: int):
    dst_ip = socket.gethostbyname(stun_host)
    stun_pkt, tx_id = build_stun_binding_request()
    s5_hdr = b"\x00\x00\x00\x01" + socket.inet_aton(dst_ip) + struct.pack("!H", stun_port)
    t0 = time.perf_counter()
    udp_sock.sendto(s5_hdr + stun_pkt, relay)
    raw, _ = udp_sock.recvfrom(2048)
    rtt_ms = (time.perf_counter() - t0) * 1000.0
    if len(raw) < 10 or raw[0] != 0 or raw[1] != 0 or raw[3] != 1:
        raise RuntimeError("收到异常 SOCKS5 UDP 响应头")
    mapped = parse_stun_mapped_addr(raw[10:], tx_id)
    return mapped, rtt_ms


def main() -> int:
    parser = argparse.ArgumentParser(description="检测 SOCKS5 代理是否满足 Nintendo Switch Nextendo UDP 联机要求")
    parser.add_argument("--host", required=True, help="代理局域网 IP (例如 192.168.1.100)")
    parser.add_argument("--port", type=int, default=7890, help="SOCKS5 端口 (默认 7890)")
    parser.add_argument("--user", default="", help="SOCKS5 用户名 (可选)")
    parser.add_argument("--password", default="", help="SOCKS5 密码 (可选)")
    args = parser.parse_args()

    print(f"[1/3] 正在连接 SOCKS5 代理 {args.host}:{args.port} 并请求 UDP ASSOCIATE ...")
    try:
        ctrl, relay_ip, relay_port = socks5_udp_associate(args.host, args.port, args.user, args.password)
    except Exception as e:
        print(f"[FAIL] 连接或 UDP ASSOCIATE 失败: {e}")
        print("       排查建议: 确认 Clash/Mihomo/v2rayN 已开启「允许局域网连接」与「UDP 转发」，且 Windows 防火墙放行该端口。")
        return 1

    print(f"[OK]  UDP ASSOCIATE 成功! 中继地址: {relay_ip}:{relay_port}")
    print("[2/3] 正在通过单条持久化 UDP 通道向两个 STUN 服务器测试 UDP 连通性与 NAT 映射一致性 ...")

    results = []
    udp_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp_sock.settimeout(4.0)
    try:
        for shost, sport in STUN_SERVERS:
            try:
                mapped, rtt_ms = test_stun_via_relay(udp_sock, (relay_ip, relay_port), shost, sport)
                if mapped:
                    print(f"      -> {shost}:{sport}  外网映射: {mapped[0]}:{mapped[1]}  延迟: {rtt_ms:.1f} ms")
                    results.append(mapped)
                else:
                    print(f"      -> {shost}:{sport}  收到响应但无法解析映射地址")
            except Exception as e:
                print(f"      -> {shost}:{sport}  UDP 测试失败: {e}")
    finally:
        udp_sock.close()
        ctrl.close()

    print("\n[3/3] 综合诊断结果:")
    if not results:
        print("[FAIL] UDP 数据包未能穿透当前代理节点！")
        print("       原因通常是: (1) 机场该节点不支持 UDP，或 (2) Clash 配置里该节点未设置 udp: true。")
        return 2

    if len(results) >= 2:
        if results[0] == results[1]:
            print("[EXCELLENT] 两个不同 STUN 目标映射出完全相同的外网 IP:Port -> 端点无关映射 (Cone NAT)!")
            print("            非常适合 Nintendo Switch / Nextendo 联机（通常可获得 NAT Type A/B）！")
        else:
            print("[WARN] 两个 STUN 目标映射出了不同的外网端口 -> 对称型 NAT (Symmetric NAT / NAT D)!")
            print("       可以进服匹配，但 P2P 联机较容易出现连接失败；建议在梯子里换一个支持 Full-Cone 的游戏节点。")
    else:
        print("[OK] UDP 转发可用！建议确保两个 STUN 均可达以确认 NAT 映射类型。")
    return 0


if __name__ == "__main__":
    sys.exit(main())
