param(
  [ValidateSet('menu', 'serve', 'provision', 'list')]
  [string]$Action = 'menu',
  [string]$Com = '',
  [string]$Ssid = '',
  [string]$Pass = '',
  [string]$Dns1 = '',
  [string]$Dns2 = '',
  [int]$Ip = 0
)

$ErrorActionPreference = 'Stop'
$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$webRoot = Join-Path (Split-Path -Parent $scriptDir) 'webflasher'

function Get-SerialList {
  $names = @{}
  Get-CimInstance Win32_PnPEntity -ErrorAction SilentlyContinue |
    Where-Object { $_.Name -match '\((COM\d+)\)' } |
    ForEach-Object { $names[$Matches[1]] = $_.Name }

  $ports = [System.IO.Ports.SerialPort]::GetPortNames() | Sort-Object
  if (-not $ports) { return @() }

  return $ports | ForEach-Object {
    [pscustomobject]@{ Port = $_; Name = $(if ($names[$_]) { $names[$_] } else { '未知设备' }) }
  }
}

function Show-SerialList {
  $list = Get-SerialList
  if (-not $list) {
    Write-Host '未检测到任何串口，请先插好开发板并确认数据线可用。' -ForegroundColor Yellow
    return
  }
  Write-Host '检测到的串口：' -ForegroundColor Cyan
  $list | ForEach-Object {
    $hint = if ($_.Name -match 'CH340|CP210|USB-SERIAL|Espressif') { '  <- 开发板' } else { '' }
    Write-Host ("  {0,-6} {1}{2}" -f $_.Port, $_.Name, $hint)
  }
}

function Start-FlasherServer {
  if (-not (Test-Path (Join-Path $webRoot 'index.html'))) {
    Write-Host "找不到 webflasher 目录：$webRoot" -ForegroundColor Red
    return
  }

  $port = 17800
  $listener = $null
  for ($i = 0; $i -lt 10; $i++) {
    try {
      $candidate = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, $port)
      $candidate.Start()
      $listener = $candidate
      break
    } catch {
      $port++
    }
  }
  if (-not $listener) {
    Write-Host '启动本地服务器失败：端口被占用。' -ForegroundColor Red
    return
  }

  $mime = @{
    '.html' = 'text/html; charset=utf-8'; '.js' = 'application/javascript';
    '.json' = 'application/json'; '.css' = 'text/css'; '.svg' = 'image/svg+xml';
    '.png' = 'image/png'; '.ico' = 'image/x-icon'; '.bin' = 'application/octet-stream'
  }

  $url = "http://localhost:$port/"
  Write-Host ''
  Show-SerialList
  Write-Host ''
  Write-Host "本地烧录页已启动：$url" -ForegroundColor Green
  Write-Host '浏览器请用 Chrome / Edge。用完按 Ctrl+C 关闭。' -ForegroundColor DarkGray
  Start-Process $url

  try {
    while ($true) {
      $client = $listener.AcceptTcpClient()
      try {
        $stream = $client.GetStream()
        $stream.ReadTimeout = 4000
        $stream.WriteTimeout = 4000
        $reader = New-Object System.IO.StreamReader($stream, [System.Text.Encoding]::ASCII)
        $requestLine = $reader.ReadLine()
        while ($reader.ReadLine()) { }
        if (-not $requestLine) { continue }

        $parts = $requestLine.Split(' ')
        $path = if ($parts.Length -ge 2) { $parts[1] } else { '/' }
        $path = [System.Uri]::UnescapeDataString(($path -split '\?')[0])
        if ($path -eq '/') { $path = '/index.html' }

        $full = [System.IO.Path]::GetFullPath((Join-Path $webRoot $path.TrimStart('/')))
        $rootFull = [System.IO.Path]::GetFullPath($webRoot)

        if (-not $full.StartsWith($rootFull, [StringComparison]::OrdinalIgnoreCase) -or -not (Test-Path $full -PathType Leaf)) {
          $body = [System.Text.Encoding]::UTF8.GetBytes('404 Not Found')
          $header = "HTTP/1.1 404 Not Found`r`nContent-Type: text/plain`r`nContent-Length: $($body.Length)`r`nConnection: close`r`n`r`n"
          $hb = [System.Text.Encoding]::ASCII.GetBytes($header)
          $stream.Write($hb, 0, $hb.Length); $stream.Write($body, 0, $body.Length)
          continue
        }

        $bytes = [System.IO.File]::ReadAllBytes($full)
        $ext = [System.IO.Path]::GetExtension($full).ToLower()
        $ctype = if ($mime.ContainsKey($ext)) { $mime[$ext] } else { 'application/octet-stream' }
        $header = "HTTP/1.1 200 OK`r`nContent-Type: $ctype`r`nContent-Length: $($bytes.Length)`r`nCache-Control: no-store`r`nConnection: close`r`n`r`n"
        $hb = [System.Text.Encoding]::ASCII.GetBytes($header)
        $stream.Write($hb, 0, $hb.Length); $stream.Write($bytes, 0, $bytes.Length)
      } catch {
        # 单个请求失败不影响服务
      } finally {
        $client.Close()
      }
    }
  } finally {
    $listener.Stop()
  }
}

function Send-Provision {
  param([string]$PortName, [string]$WifiName, [string]$WifiPass, [string]$D1, [string]$D2, [int]$FixedIp)

  $port = New-Object System.IO.Ports.SerialPort $PortName, 115200, 'None', 8, 'One'
  $port.DtrEnable = $false
  $port.RtsEnable = $false
  $port.ReadTimeout = 500

  try {
    $port.Open()
  } catch {
    Write-Host "打开 $PortName 失败：$($_.Exception.Message)" -ForegroundColor Red
    Write-Host '请关闭串口监视器等占用的程序，或拔插一次 USB。' -ForegroundColor Yellow
    return
  }

  # 多数 CH340 板子在打开串口时会自动复位一次，等它启动完再发指令
  Start-Sleep -Milliseconds 2500
  $port.DiscardInBuffer()

  $line = "WIFI`t$WifiName`t$WifiPass`t$D1`t$D2`t$FixedIp`n"
  $bytes = [System.Text.Encoding]::UTF8.GetBytes($line)
  $port.Write($bytes, 0, $bytes.Length)

  $buf = ''
  $deadline = (Get-Date).AddSeconds(25)
  while ((Get-Date) -lt $deadline) {
    $buf += $port.ReadExisting()
    if ($buf -match 'ERR') { break }
    if ($buf -match 'WiFi up:\s*(\d+\.\d+\.\d+\.\d+)') { break }
    Start-Sleep -Milliseconds 120
  }
  $port.Close()

  $ipMatch = [regex]::Match($buf, 'WiFi up:\s*(\d+\.\d+\.\d+\.\d+)')

  if ($ipMatch.Success) {
    $ip = $ipMatch.Groups[1].Value
    Write-Host "写入成功，设备已联网：http://$ip" -ForegroundColor Green
    Write-Host '面板登录：admin / 123456'
    Write-Host ''
    Write-Host '⚠️ 必须断电重启设备：拔掉 USB / 电源，等 3 秒后再插上，新配置才会生效。' -ForegroundColor Red
  } elseif ($buf -match 'ERR\s*(\S+)') {
    Write-Host "设备拒绝：$($Matches[0])" -ForegroundColor Red
    Write-Host 'ERR ssid = 名称为空；ERR dns = DNS 非法；ERR ip = 末位不在 2-254。' -ForegroundColor Yellow
  } elseif ($buf -match 'OK') {
    Write-Host '写入成功。' -ForegroundColor Green
    Write-Host '⚠️ 必须断电重启设备：拔掉 USB / 电源，等 3 秒后再插上，新配置才会生效。' -ForegroundColor Red
    Write-Host '重启后 IP 可在路由器设备列表或串口日志中查看；面板登录 admin / 123456。'
  } else {
    Write-Host '没有收到回复。请确认：设备已刷本固件、串口未被子程序占用、已按 EN 复位。' -ForegroundColor Yellow
    Write-Host "串口原始输出：$($buf.Trim())" -ForegroundColor DarkGray
  }
}

function Invoke-Provision {
  if (-not $Com) {
    Show-SerialList
    Write-Host ''
    $Com = Read-Host '串口（如 COM5）'
  }
  if (-not $Ssid) { $Ssid = Read-Host 'WiFi 名称' }
  if (-not $Pass) {
    $secure = Read-Host 'WiFi 密码（留空表示开放网络）'
    $Pass = $secure
  }
  if (-not $Dns1) { $Dns1 = Read-Host '上游 DNS 1（可选，回车跳过）' }
  if (-not $Dns2) { $Dns2 = Read-Host '上游 DNS 2（可选，回车跳过）' }
  if ($Ip -eq 0) {
    $ipText = Read-Host '固定 IP 末位 2-254（可选，回车用 DHCP）'
    if ($ipText) { $Ip = [int]$ipText }
  }

  if (-not $Ssid) { Write-Host 'WiFi 名称不能为空。' -ForegroundColor Red; return }
  if ($Ip -ne 0 -and ($Ip -lt 2 -or $Ip -gt 254)) {
    Write-Host 'IP 末位必须是 2-254。' -ForegroundColor Red; return
  }

  Send-Provision -PortName $Com -WifiName $Ssid -WifiPass $Pass -D1 $Dns1 -D2 $Dns2 -FixedIp $Ip
}

if ($Action -eq 'serve') { Start-FlasherServer; return }
if ($Action -eq 'list') { Show-SerialList; return }
if ($Action -eq 'provision') { Invoke-Provision; return }

while ($true) {
  Write-Host ''
  Write-Host '===== ESP DNS AdBlock 工具 =====' -ForegroundColor Cyan
  Write-Host '  1. 打开本地烧录页（自动启动，不依赖外网）'
  Write-Host '  2. 串口配置 WiFi（不用浏览器）'
  Write-Host '  3. 查看串口列表'
  Write-Host '  Q. 退出'
  $choice = Read-Host '请选择'
  switch ($choice) {
    '1' { Start-FlasherServer }
    '2' { Invoke-Provision }
    '3' { Show-SerialList }
    'q' { return }
    'Q' { return }
    default { Write-Host '无效选项。' -ForegroundColor Yellow }
  }
}
