<#
.SYNOPSIS
  NX-Proxy Windows 原生配置同步脚本 (PowerShell 5.1+，无需安装 Python)
.DESCRIPTION
  1. 自动检测本机局域网 IP 及 Clash / Mihomo / v2rayN / sing-box 的 SOCKS5 端口
  2. 支持解析机场订阅链接 (Clash YAML 或 Base64 ss:// / socks5:// 列表) 中的直连兼容节点
  3. 输出 Nintendo Switch SD 卡可用的 config.ini (sdmc:/config/nx-proxy/config.ini)
.EXAMPLE
  .\sync_nodes.ps1 -DetectLocal -AddHotspot -SubUrl "https://example.com/sub" -OutPath "..\personal-config\config.ini"
#>
param(
    [switch]$DetectLocal,
    [switch]$AddHotspot,
    [string]$SubUrl = "",
    [string]$SubFile = "",
    [string]$Scope = "games_and_ssl",
    [string]$OutPath = "config.ini"
)

$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"
$SupportedSsMethods = @("chacha20-ietf-poly1305", "aes-256-gcm", "aes-128-gcm")

function Sanitize-Name([string]$raw, [string]$fallback) {
    $c = [regex]::Replace($raw.Trim(), "[^A-Za-z0-9_\-]", "_")
    $c = [regex]::Replace($c, "_+", "_").Trim("_")
    if ([string]::IsNullOrWhiteSpace($c)) { $c = $fallback }
    if ($c.Length -gt 28) { $c = $c.Substring(0, 28) }
    return $c
}

function Decode-Base64Url([string]$s) {
    $t = $s.Trim().Replace('-', '+').Replace('_', '/')
    $mod = $t.Length % 4
    if ($mod -gt 0) { $t += ('=' * (4 - $mod)) }
    return [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String($t))
}

function Get-LanIp {
    try {
        $sock = New-Object System.Net.Sockets.Socket([System.Net.Sockets.AddressFamily]::InterNetwork, [System.Net.Sockets.SocketType]::Dgram, [System.Net.Sockets.ProtocolType]::Udp)
        $sock.Connect("8.8.8.8", 80)
        $ip = ([System.Net.IPEndPoint]$sock.LocalEndPoint).Address.ToString()
        $sock.Close()
        if ($ip -and -not $ip.StartsWith("127.")) { return $ip }
    } catch {}
    return $null
}

function Test-Socks5Port([string]$targetHost, [int]$port) {
    try {
        $tcp = New-Object System.Net.Sockets.TcpClient
        $ar = $tcp.BeginConnect($targetHost, $port, $null, $null)
        if (-not $ar.AsyncWaitHandle.WaitOne(600, $false)) { $tcp.Close(); return $false }
        $tcp.EndConnect($ar)
        $stream = $tcp.GetStream()
        $stream.ReadTimeout = 600
        $stream.WriteTimeout = 600
        $hello = [byte[]](5, 1, 0)
        $stream.Write($hello, 0, 3)
        $buf = New-Object byte[] 2
        $n = $stream.Read($buf, 0, 2)
        $tcp.Close()
        return ($n -eq 2 -and $buf[0] -eq 5)
    } catch {
        return $false
    }
}

function Parse-SsUri([string]$uri, [int]$idx) {
    if (-not $uri.StartsWith("ss://")) { return $null }
    $body = $uri.Substring(5)
    $remark = ""
    $hashIdx = $body.IndexOf('#')
    if ($hashIdx -ge 0) {
        $remark = [System.Uri]::UnescapeDataString($body.Substring($hashIdx + 1))
        $body = $body.Substring(0, $hashIdx)
    }
    $qIdx = $body.IndexOf('?')
    if ($qIdx -ge 0) { $body = $body.Substring(0, $qIdx) }

    $method = ""; $password = ""; $nodeHost = ""; $nodePort = 0
    if ($body.Contains('@')) {
        $atIdx = $body.LastIndexOf('@')
        $userInfo = $body.Substring(0, $atIdx)
        $hostPort = $body.Substring($atIdx + 1)
        try { $decoded = Decode-Base64Url $userInfo } catch { $decoded = [System.Uri]::UnescapeDataString($userInfo) }
        $cIdx = $decoded.IndexOf(':')
        if ($cIdx -lt 0) { return $null }
        $method = $decoded.Substring(0, $cIdx).Trim().ToLower()
        $password = $decoded.Substring($cIdx + 1)
        $pIdx = $hostPort.LastIndexOf(':')
        if ($pIdx -lt 0) { return $null }
        $nodeHost = $hostPort.Substring(0, $pIdx).Trim('[', ']')
        $nodePort = [int]$hostPort.Substring($pIdx + 1)
    } else {
        try { $decoded = Decode-Base64Url $body } catch { return $null }
        $atIdx = $decoded.LastIndexOf('@')
        if ($atIdx -lt 0) { return $null }
        $cred = $decoded.Substring(0, $atIdx)
        $hostPort = $decoded.Substring($atIdx + 1)
        $cIdx = $cred.IndexOf(':')
        $pIdx = $hostPort.LastIndexOf(':')
        if ($cIdx -lt 0 -or $pIdx -lt 0) { return $null }
        $method = $cred.Substring(0, $cIdx).Trim().ToLower()
        $password = $cred.Substring($cIdx + 1)
        $nodeHost = $hostPort.Substring(0, $pIdx).Trim('[', ']')
        $nodePort = [int]$hostPort.Substring($pIdx + 1)
    }

    if ($SupportedSsMethods -notcontains $method) { return $null }
    return [PSCustomObject]@{
        Name     = Sanitize-Name $remark "ss_$idx"
        Type     = "ss"
        Host     = $nodeHost
        Port     = $nodePort
        Username = ""
        Password = $password
        Method   = $method
    }
}

function Parse-ClashYaml([string]$text) {
    $out = New-Object System.Collections.Generic.List[object]
    $stats = @{}
    $inProxies = $false
    $cur = @{}

    $flush = {
        if ($cur.Count -eq 0) { return }
        $pt = ""
        if ($cur.ContainsKey("type")) { $pt = ($cur["type"]).ToString().ToLower() }
        if ($pt) {
            if (-not $stats.ContainsKey($pt)) { $stats[$pt] = 0 }
            $stats[$pt]++
        }
        if ($pt -eq "ss") {
            $cipher = if ($cur.ContainsKey("cipher")) { $cur["cipher"].ToString().ToLower() } else { "" }
            $hasPlugin = $cur.ContainsKey("plugin") -and -not [string]::IsNullOrWhiteSpace($cur["plugin"])
            if (-not $hasPlugin -and ($SupportedSsMethods -contains $cipher) -and $cur.ContainsKey("server") -and $cur.ContainsKey("port")) {
                $out.Add([PSCustomObject]@{
                    Name     = Sanitize-Name ($cur["name"]) ("ss_" + ($out.Count + 1))
                    Type     = "ss"
                    Host     = $cur["server"].ToString().Trim()
                    Port     = [int]$cur["port"]
                    Username = ""
                    Password = if ($cur.ContainsKey("password")) { $cur["password"].ToString() } else { "" }
                    Method   = $cipher
                })
            }
        } elseif ($pt -eq "socks5" -and $cur.ContainsKey("server") -and $cur.ContainsKey("port")) {
            $out.Add([PSCustomObject]@{
                Name     = Sanitize-Name ($cur["name"]) ("s5_" + ($out.Count + 1))
                Type     = "socks5"
                Host     = $cur["server"].ToString().Trim()
                Port     = [int]$cur["port"]
                Username = if ($cur.ContainsKey("username")) { $cur["username"].ToString() } else { "" }
                Password = if ($cur.ContainsKey("password")) { $cur["password"].ToString() } else { "" }
                Method   = ""
            })
        }
    }

    foreach ($line in ($text -split "`r?`n")) {
        $s = $line.Trim()
        if ([string]::IsNullOrWhiteSpace($s) -or $s.StartsWith("#")) { continue }
        if (-not $line.StartsWith(" ") -and -not $line.StartsWith("`t")) {
            if ($s.StartsWith("proxies:")) {
                $inProxies = $true; $cur = @{}
            } else {
                if ($inProxies) { & $flush; $cur = @{} }
                $inProxies = $false
            }
            continue
        }
        if (-not $inProxies) { continue }

        if ($s.StartsWith("- {") -and $s.EndsWith("}")) {
            & $flush; $cur = @{}
            $inner = $s.Substring(3, $s.Length - 4)
            $matches = [regex]::Matches($inner, "([A-Za-z0-9_\-]+)\s*:\s*(?:'([^']*)'|`"([^`"]*)`"|([^,}]*))")
            foreach ($m in $matches) {
                $k = $m.Groups[1].Value.Trim()
                $v = if ($m.Groups[2].Success) { $m.Groups[2].Value } elseif ($m.Groups[3].Success) { $m.Groups[3].Value } else { $m.Groups[4].Value.Trim() }
                $cur[$k] = $v
            }
            & $flush; $cur = @{}
            continue
        }

        if ($s.StartsWith("- ")) {
            & $flush; $cur = @{}
            $s = $s.Substring(2).Trim()
        }
        $colon = $s.IndexOf(':')
        if ($colon -gt 0) {
            $k = $s.Substring(0, $colon).Trim()
            $v = $s.Substring($colon + 1).Trim()
            if (($v.StartsWith("'") -and $v.EndsWith("'")) -or ($v.StartsWith('"') -and $v.EndsWith('"'))) {
                $v = $v.Substring(1, $v.Length - 2)
            }
            $cur[$k] = $v
        }
    }
    if ($inProxies) { & $flush }
    return @{ Profiles = $out; Stats = $stats }
}

$profiles = New-Object System.Collections.Generic.List[object]

if ($DetectLocal) {
    $lanIp = Get-LanIp
    if ($lanIp) {
        Write-Host "[*] 本机局域网 IP: $lanIp"
        $ports = @(
            @{ Name = "pc_clash";   Port = 7890 },
            @{ Name = "pc_mihomo";  Port = 7897 },
            @{ Name = "pc_v2rayn";  Port = 10808 },
            @{ Name = "pc_singbox"; Port = 1080 },
            @{ Name = "pc_nekoray"; Port = 2080 }
        )
        foreach ($p in $ports) {
            if (Test-Socks5Port $lanIp $p.Port) {
                Write-Host "    [+] 发现局域网 SOCKS5: $($lanIp):$($p.Port) ($($p.Name))"
                $profiles.Add([PSCustomObject]@{
                    Name = $p.Name; Type = "socks5"; Host = $lanIp; Port = $p.Port; Username = ""; Password = ""; Method = ""
                })
            } elseif (Test-Socks5Port "127.0.0.1" $p.Port) {
                Write-Host "    [!] 端口 $($p.Port) ($($p.Name)) 仅监听 127.0.0.1，请在梯子中开启「允许局域网连接 (Allow LAN)」!"
            }
        }
    }
}

if ($AddHotspot) {
    $profiles.Add([PSCustomObject]@{ Name = "android_hotspot"; Type = "socks5"; Host = "192.168.43.1"; Port = 7890; Username = ""; Password = ""; Method = "" })
    $profiles.Add([PSCustomObject]@{ Name = "ios_hotspot";     Type = "socks5"; Host = "172.20.10.1";  Port = 1082; Username = ""; Password = ""; Method = "" })
}

$rawSub = ""
if ($SubFile) {
    $rawSub = Get-Content -Path $SubFile -Raw -Encoding UTF8
} elseif ($SubUrl) {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    Write-Host "[*] 正在拉取机场订阅 (Clash 格式优先)..."
    $wc = New-Object System.Net.WebClient
    $wc.Encoding = [System.Text.Encoding]::UTF8
    $wc.Headers.Add("User-Agent", "Clash/1.18")
    $rawSub = $wc.DownloadString($SubUrl)
    $wc.Dispose()
}

if ($rawSub) {
    if ($rawSub -match "(?m)^proxies\s*:") {
        $parsed = Parse-ClashYaml $rawSub
        $statPairs = @()
        foreach ($k in $parsed.Stats.Keys) { $statPairs += "$k=$($parsed.Stats[$k])" }
        Write-Host "[*] 订阅节点协议统计: $($statPairs -join ', ')"
        Write-Host "[+] 提取到 $($parsed.Profiles.Count) 个 NSL 机内直连兼容节点 (SS-AEAD / SOCKS5)"
        foreach ($item in $parsed.Profiles) { $profiles.Add($item) }
    } else {
        $text = $rawSub.Trim()
        if (-not $text.Contains("://")) {
            try { $text = Decode-Base64Url $text } catch {}
        }
        $protoCounts = @{}
        $idx = 0
        $compat = 0
        foreach ($line in ($text -split "`r?`n")) {
            $l = $line.Trim()
            if (-not $l) { continue }
            $idx++
            if ($l -match "^([A-Za-z0-9+\-]+)://") {
                $scheme = $Matches[1].ToLower()
                if (-not $protoCounts.ContainsKey($scheme)) { $protoCounts[$scheme] = 0 }
                $protoCounts[$scheme]++
            }
            $ss = Parse-SsUri $l $idx
            if ($ss) { $profiles.Add($ss); $compat++ }
        }
        $statPairs = @()
        foreach ($k in $protoCounts.Keys) { $statPairs += "$k=$($protoCounts[$k])" }
        Write-Host "[*] 订阅节点协议统计: $($statPairs -join ', ')"
        Write-Host "[+] 提取到 $compat 个 NSL 机内直连兼容节点 (SS-AEAD)"
    }
}

if ($profiles.Count -eq 0) {
    $lanIp = Get-LanIp
    if (-not $lanIp) { $lanIp = "192.168.1.100" }
    $profiles.Add([PSCustomObject]@{ Name = "pc_clash"; Type = "socks5"; Host = $lanIp; Port = 7890; Username = ""; Password = ""; Method = "" })
}

# Deduplicate and cap at 16 profiles (Switch config limit)
$seen = @{}
$finalProfiles = New-Object System.Collections.Generic.List[object]
foreach ($p in $profiles) {
    if ($finalProfiles.Count -ge 16) { break }
    $base = $p.Name
    $cand = $base
    $n = 2
    while ($seen.ContainsKey($cand.ToLower())) {
        $prefix = if ($base.Length -gt 24) { $base.Substring(0, 24) } else { $base }
        $cand = "${prefix}_${n}"
        $n++
    }
    $seen[$cand.ToLower()] = $true
    $p.Name = $cand
    $finalProfiles.Add($p)
}

$active = $finalProfiles[0].Name
$sb = New-Object System.Text.StringBuilder
[void]$sb.AppendLine("# Generated by NX-Proxy sync_nodes.ps1")
[void]$sb.AppendLine("# Copy to: sdmc:/config/nx-proxy/config.ini")
[void]$sb.AppendLine("")
[void]$sb.AppendLine("[global]")
[void]$sb.AppendLine("enabled = 1")
[void]$sb.AppendLine("active_profile = $active")
[void]$sb.AppendLine("mitm_scope = $Scope")
[void]$sb.AppendLine("udp_enabled = 1")
[void]$sb.AppendLine("udp_session_timeout_sec = 180")
[void]$sb.AppendLine("connect_timeout_ms = 5000")
[void]$sb.AppendLine("bypass_lan = 1")
[void]$sb.AppendLine("log_level = 1")
[void]$sb.AppendLine("include_titles =")
[void]$sb.AppendLine("exclude_titles =")
[void]$sb.AppendLine("")

foreach ($p in $finalProfiles) {
    [void]$sb.AppendLine("[profile.$($p.Name)]")
    [void]$sb.AppendLine("type = $($p.Type)")
    [void]$sb.AppendLine("host = $($p.Host)")
    [void]$sb.AppendLine("port = $($p.Port)")
    if ($p.Type -eq "socks5") {
        [void]$sb.AppendLine("username = $($p.Username)")
        [void]$sb.AppendLine("password = $($p.Password)")
    } else {
        [void]$sb.AppendLine("method = $($p.Method)")
        [void]$sb.AppendLine("password = $($p.Password)")
    }
    [void]$sb.AppendLine("")
}

$outFull = [System.IO.Path]::GetFullPath($OutPath)
$outDir = [System.IO.Path]::GetDirectoryName($outFull)
if ($outDir -and -not (Test-Path $outDir)) {
    New-Item -ItemType Directory -Path $outDir -Force | Out-Null
}
[System.IO.File]::WriteAllText($outFull, $sb.ToString(), (New-Object System.Text.UTF8Encoding($false)))

Write-Host "[OK] 已写入 $($finalProfiles.Count) 个节点到: $outFull"
Write-Host "     已包含节点名: $(($finalProfiles | ForEach-Object { "$($_.Name)($($_.Type))" }) -join ', ')"
