# NX-Proxy (`nx-proxy-mitm`) — Nintendo Switch 机内联机代理系统模块

专为运行 **Atmosphère（大气层）** 的 Nintendo Switch / Switch Lite 开发的轻量级机内网络代理插件，面向 **Nextendo 私服联机** 及其他需要低抖动 **TCP + UDP（Full-Cone NAT）** 转发的联机场景。

---

## 核心特性

1. **真正接管游戏 TCP + UDP 全流量（突破 Switch 自带代理只能 HTTP 的限制）**
   - 作为大气层后台系统模块（`TitleID: 4200000000000509`）拦截 Horizon OS 的 `bsd:u`（BSD Socket 服务）。
   - 采用 **Native FD 复用架构**：直接复用游戏自身在底层 `bsd:u` 中的真实 Socket 句柄，`Poll` / `Select`、缓冲区配额与系统稳定性原生兼容，总内存占用极低（仅约 2.5 MB 堆预算，运行在系统核心 CPU3，不抢游戏帧率）。
2. **Full-Cone NAT 语义优化（解决 NAT D/F、进房失败、掉线）**
   - **SOCKS5 模式（RFC 1928 / 1929）**：支持完整 TCP `CONNECT` 与持久化 `UDP ASSOCIATE`（在 `bsd:s` 上为每个游戏 UDP Socket 维持一条长连接 TCP 控制信道，并自动修正 Clash/v2rayN/sing-box 返回 `0.0.0.0` 中继地址的常见兼容问题），只要上游代理节点支持 Full-Cone，即可稳定维持 NAT A/B。
   - **Shadowsocks AEAD 直连模式（完全脱离电脑）**：内置零依赖密码学引擎，原生支持 `chacha20-ietf-poly1305`、`aes-256-gcm`、`aes-128-gcm` 的 TCP 流加密与**无状态单包 UDP 加密**（丢包/乱序不卡死状态机），出门连任意 Wi-Fi/热点也能直接走机场或自建节点。
3. **专为 Nextendo / Prelude 联机设计（零服务冲突）**
   - Nextendo / Prelude 主要通过 `dns.mitm`（域名重定向）和 `ssl`（证书替换）工作，不占用 `bsd:u`。
   - 默认 `mitm_scope = games_and_ssl` 同时接管游戏本体（UDP/P2P/NEX）与 `ssl` 模块（Nextendo 登录/匹配 HTTPS），并自动放行局域网/回环/组播地址与核心系统服务。
   - 内置 `bsd:u` 冲突检测：若机器上安装了其他同样拦截 `bsd:u` 的插件（如 `wireguard-nx`、`ryu_ldn_nx`），不会导致大气层崩溃，而是在 Tesla 面板和日志中明确提示冲突。
4. **游戏内 Tesla / Ultrahand 快捷面板 (`nx-proxy.ovl`)**
   - 联机中途按 `L + 方向键下 + 右摇杆按下` 呼出，支持：
     - 一键开关代理 / 开关 UDP 转发
     - 在线热切换最多 16 个节点（无需重启游戏或主机）
     - 实时查看 TCP 连接数、活跃 UDP-NAT 会话数、UDP 收发包计数与错误数
     - 一键测试当前节点真实握手延迟（ms）
     - 热重载 `config.ini`

---

## 目录结构

```text
nx-proxy-mitm/
├── sysmodule/                 # 大气层后台系统模块 (输出 exefs.nsp + boot2.flag)
│   ├── Makefile
│   ├── config.json            # NPDM 权限清单 (TitleID: 4200000000000509)
│   └── source/                # C++20 完整源码 (sm_mitm / ipc / bsd_mitm / socks5 / ss-aead / control)
├── overlay/                   # Tesla / Ultrahand 游戏内快捷面板 (输出 nx-proxy.ovl)
│   ├── Makefile
│   └── source/main.cpp
├── config/
│   └── config.ini             # 默认配置模板 (放到 sdmc:/config/nx-proxy/config.ini)
├── tools/
│   ├── sync_nodes.py          # 电脑端配置同步工具（扫描本机 Clash/v2rayN/sing-box，或导入机场 YAML/订阅）
│   └── pc_socks5_check.py     # SOCKS5 UDP ASSOCIATE + STUN Full-Cone NAT 预检工具
└── .github/workflows/build.yml # GitHub Actions 云端一键编译（自动打包 SD 卡即拷即用 zip）
```

---

## 一、如何编译（二选一）

### 方式 A：GitHub Actions 云端一键编译（最省事，无需装任何编译环境）
1. 将本目录推送到你自己的 GitHub 仓库（公开或私有均可）。
2. 打开仓库的 **Actions** 页面，运行 **Build NX-Proxy** 工作流。
3. 约 1 分钟后在 Artifacts 下载 **`nx-proxy-sd-release.zip`**，直接解压覆盖到 Switch SD 卡根目录即可。

### 方式 B：本地 Docker / devkitPro 编译
如果电脑安装了 Docker Desktop，在项目根目录执行：
```bash
docker run --rm -v "${PWD}:/work" -w /work devkitpro/devkita64:latest bash -c "
  make -C sysmodule -j &&
  git clone --depth 1 https://github.com/WerWolv/libtesla.git overlay/libtesla &&
  make -C overlay -j &&
  mkdir -p dist/config/nx-proxy &&
  cp config/config.ini dist/config/nx-proxy/config.ini
"
```
编译产物会统一输出到 `dist/` 目录，结构直接对应 SD 卡根目录：
- `dist/atmosphere/contents/4200000000000509/exefs.nsp`
- `dist/atmosphere/contents/4200000000000509/flags/boot2.flag`
- `dist/switch/.overlays/nx-proxy.ovl`
- `dist/config/nx-proxy/config.ini`

---

## 二、SD 卡安装与使用步骤

1. 将编译得到的 `atmosphere/`、`switch/`、`config/` 三个文件夹复制到 NSL 的 SD 卡根目录（若需游戏内开关面板，请确认已安装 Tesla / Ultrahand 与 `nx-ovlloader`）。
2. 编辑 `sdmc:/config/nx-proxy/config.ini`（或直接用下方 `tools/sync_nodes.py` 自动生成）。
3. 重启 NSL 进入大气层，开机后 `nx-proxy` 会自动随 `boot2.flag` 在后台启动。
4. 呼出 Tesla / Ultrahand 面板，打开 **NX-Proxy**：
   - 确认 **MITM State** 显示 `Active (bsd:u MITM)`。
   - 按 A 点击 **Test Active Proxy Ping**，确认显示延迟（如 `12 ms (OK)`）。
5. 启动 Nextendo 联机游戏，即可在面板中观察到 `UDP TX/RX` 计数实时增长。

---

## 三、4 种常见梯子接入配置指南

### 场景 1：家里连 Wi-Fi，对接电脑上的 Clash / Mihomo / v2rayN / sing-box（推荐，协议全兼容）
如果你的机场节点是 VLESS / VMess / Trojan / Hysteria2 / TUIC，推荐由电脑梯子负责解包，NSL 通过 SOCKS5 极速直连：
1. 在电脑代理软件中开启 **「允许局域网连接 (Allow LAN)」**，并在节点设置中确保开启 **UDP 转发 (`udp: true`)**；同时在 Windows 防火墙放行代理软件（专用网络）。
2. 在电脑上运行预检工具，确认 UDP 转发和 Full-Cone NAT 均正常：
   ```powershell
   python tools/pc_socks5_check.py --host 你的电脑局域网IP --port 7890
   ```
3. 自动生成配置写入 SD 卡：
   ```powershell
   python tools/sync_nodes.py --detect-local --add-hotspot --out E:\config\nx-proxy\config.ini
   ```
   *(将 `E:` 换成你读卡器里的 SD 卡盘符)*

### 场景 2：外出连手机热点，对接手机上的梯子（脱离电脑）
1. 手机开启个人热点，并在手机代理软件（Clash Meta / Nekobox / Shadowrocket）中开启 **「允许局域网连接」** 与 **UDP 转发**。
2. 在 `config.ini` 中选择 `[profile.phone_hotspot]`：
   - **Android 热点网关**通常为 `192.168.43.1`（或 `192.168.137.1`），Clash Meta 默认端口 `7890`。
   - **iOS 热点网关**通常为 `172.20.10.1`，Shadowrocket 默认 SOCKS5 端口可在「设置 -> 代理 -> 代理共享」查看（通常为 `1082`）。

### 场景 3：完全脱离电脑和手机梯子，NSL 直连机场 Shadowsocks 节点
如果你的机场订阅包含 **Shadowsocks AEAD**（`chacha20-ietf-poly1305` / `aes-256-gcm` / `aes-128-gcm`）节点，可直接导入给 NSL 独立运行：
```powershell
# 从 Clash YAML 配置文件一键提取所有直连兼容节点
python tools/sync_nodes.py --detect-local --clash-yaml "你的Clash配置.yaml" --out config/config.ini

# 或直接传入单条 ss:// 节点链接
python tools/sync_nodes.py --uri "ss://...@jp.example.com:443#JP-Game" --out config/config.ini
```

---

## 四、Nextendo 稳定联机排查与调优清单

1. **节点选择决定联机上限**：
   - 优先选择 **支持 Full-Cone NAT（端点无关映射）**、**开启 UDP**、且地理上靠近 Nextendo 服务器或常见联机对手区域的低抖动节点（通常日区 / 港台 / 新加坡专线最优）。
   - 用 `tools/pc_socks5_check.py` 跑一下，看到 **`端点无关映射 (Cone NAT)`** 即为联机最佳节点；若提示 `Symmetric NAT (NAT D)`，建议更换节点。
2. **关于与其他插件的冲突**：
   - 大气层对同一个系统服务（`bsd:u`）只允许挂载一个 MITM 模块。
   - **Nextendo / Prelude** 不占用 `bsd:u`，可以完美共存；如果你同时装了 `wireguard-nx` 或 `ryu_ldn_nx`，请先移除它们的 `boot2.flag` 再启用 `nx-proxy`。
3. **如遇特定游戏异常或只需加速某一款游戏**：
   - 可在 `config.ini` 的 `include_titles` 中填入游戏 16 位 TitleID（例如仅加速《马里奥赛车8 豪华版》：`include_titles = 0100152000022000`）。
   - 排查日志请查看 `sdmc:/config/nx-proxy/nx-proxy.log`（可将 `log_level = 2` 打开详细日志）。
