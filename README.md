# ESP DNS AdBlock

把一块十几块钱的 ESP32 变成**全屋 DNS 广告拦截器**。无 PSRAM 要求，支持 **ESP32 / ESP32-C3 / ESP32-S3 / ESP32-C6**，浏览器一键烧录，网页或串口直配 WiFi，无需额外软件。

A Pi-hole-class DNS sinkhole for the ESP32 family. Flash it from the browser, provision it from USB or your phone.

> 基于 [M-Abozaid/esp32-c3-adblock](https://github.com/M-Abozaid/esp32-c3-adblock)（MIT）。本仓库在其基础上做了通用化改造：多芯片支持、网页烧录、免热点配网、固定 IP、国内镜像自动更新。

---

## 特性

- **网页一键烧录**：Chrome / Edge 插 USB 选型号即可，不装工具链、不装驱动（多数板子）
- **两种配网方式**
  - 网页直配：烧录页填 WiFi / 密码 / 上游 DNS / 固定 IP 末位，走 USB 串口写入，不碰热点
  - 热点兜底：`DNSBlock-XXXX` → `http://192.168.4.1`
- **固定 IP**：只填末位（2–254），自动沿用 DHCP 的网段与网关，重启地址不变，避免多 DHCP 环境抢地址
- **开机自动拉取规则**：联网约 12 秒后自动下载屏蔽表（约 22 万条，含 anti-AD / yhosts / DD-AD 等国内列表）；GitHub 地址优先走国内镜像（`ghfast.top` → `ghproxy.net` → `gh-proxy.com` → 直连）
- **中文面板**：用设备 IP 访问（配网页、串口日志、路由器列表都能看到），实时查询日志、客户端统计、封禁设备、自定义域名、远程屏蔽表与固件 OTA
- **省内存**：14 万+ 域名压成排序的 40 位哈希放 flash，二分查找，约 50 KB RAM
- **安全**：修改类接口需 HTTP Basic 认证 + CSRF 头；屏蔽表更新前校验完整性、大小与排序，坏文件不会顶掉可用列表
- **默认登录**：`admin / 123456`（仅内网使用，见下方安全提醒）

## 硬件要求

| 型号 | 最低 Flash | 说明 |
|---|---|---|
| ESP32-C3 | 4 MB | 推荐，便宜、USB 直连免驱动 |
| ESP32-C6 | 4 MB | Wi-Fi 6；固件余量仅约 8 KB |
| ESP32-S3 | 4 MB | 双核，余量充足 |
| ESP32（DevKit） | 4 MB | 经典款，多数需要 CH340 / CP210x 驱动 |

分区表固定为 4 MB 双 OTA 布局（两个 1.3125 MB 应用槽 + 1.3125 MB LittleFS 存屏蔽表）。8 MB 板子也能用，只占前 4 MB。

## 快速开始

### 方式一：网页烧录（推荐）

1. 用桌面版 **Chrome / Edge** 打开烧录页（需 HTTPS 或 localhost）
2. USB 连板子 → 选对应型号 → 「一键安装」→ 在弹窗里选 COM 口
3. 烧完保持 USB，在第 4 节填写：
   - WiFi 名称 / 密码
   - 上游 DNS（可选，留空自动用阿里 DNS / 路由器 DNS）
   - 固定 IP 末位（可选，2–254，留空用 DHCP）
4. 点「写入设备并重启」，设备自动联网并拉取规则
5. **⚠️ 断电重启设备**：拔掉 USB / 电源，等 3 秒再插上（只按复位键或等自动重启可能不生效）
6. 用页面显示的设备 IP 打开面板，登录 `admin / 123456`

### 方式二：热点配网

烧录后不接串口，用手机连 `DNSBlock-XXXX`（开放网络）→ 自动弹出或打开 `http://192.168.4.1` → 填写保存 → 设备重启入网。

### 让拦截生效

把路由器的 DHCP 下发的 DNS 改成设备 IP（全屋生效），或只改单台设备的 DNS。
建议在路由器里给设备做 **IP/MAC 绑定**；若用固定 IP，末位请选在 DHCP 池之外（如池是 100–200，就选 210）。

## Windows 免安装工具（可选）

下载仓库 ZIP 并解压后，双击即可用，**不需要 Python、Node 或任何依赖**：

| 文件 | 作用 |
|---|---|
| `本地烧录页.bat` | 自动检测串口并启动本地服务器，打开 `http://localhost:17800`（localhost 同样满足 Web Serial 的安全要求，**不需要外网**） |
| `串口配网.bat` | 不打开浏览器，直接按提示输入 WiFi / 密码 / DNS / 固定 IP 末位，通过串口写入设备 |
| `Windows工具.bat` | 菜单版，包含上面两项 + 串口列表 |

命令行/AI 自动化调用（可被任意脚本或 AI 工具驱动）：

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File windows\tool.ps1 list
powershell -NoProfile -ExecutionPolicy Bypass -File windows\tool.ps1 provision `
  -Com COM5 -Ssid "MyWiFi" -Pass "12345678" -Dns1 223.5.5.5 -Ip 210
```

> 串口配网的前提：设备已刷本固件，且串口没有被串口监视器之类占用。写入后设备自动重启、联网并拉取规则。

## 固定 IP 说明

- 只填末位，例：家里网段 `192.168.21.x`，填 `210` → 设备地址 `192.168.21.210`
- 网段 / 掩码 / 网关仍取自 DHCP，所以不需要知道网络细节
- 首次设置会自动重启一次（先记录网段，再在下次开机前应用静态地址）；之后每次开机直接生效
- 若新地址与网关冲突、或连续两次应用失败，会自动回退 DHCP 并停用固定 IP，不会陷入重启循环
- 改错导致失联：断电，**按住 BOOT 上电**可清除 WiFi 与配置，回到配网模式，无需重刷

## 自建与发布

```bash
pip install platformio
pio run -e c3                  # 单型号
python tools/build_all.py      # 四型号 + 生成烧录页所需产物
```

产物结构：

```
webflasher/
├─ index.html                 # 烧录页（含网页直配串口）
├─ manifest-{c3,c6,s3,esp32dev}.json
└─ firmware/<型号>/*.bin      # bootloader / partitions / boot_app0 / app
```

发布烧录页：把 **`webflasher/`** 目录作为静态站点根目录，推荐 Cloudflare Pages（国内可达性优于 GitHub Pages），也可用任意 HTTPS 静态托管。
GitHub Pages 只支持仓库根目录或 `/docs`，因此直接发布本目录需要额外的构建步骤。

**必须 HTTPS**，否则浏览器不开放 Web Serial。

### 用固定 WiFi 编译（可选）

复制 `src/secrets.example.h` 为 `src/secrets.h` 并填写，该文件已被 `.gitignore` 忽略。不填则走配网流程。

### 屏蔽表

```bash
python tools/build_blocklist.py    # 生成 data/blocklist.bin
```

设备也可通过面板上传，或由远程 URL 自动更新。默认列表由八份公开规则合成并去重：

| 来源 | 覆盖 |
|---|---|
| StevenBlack hosts | 国际广告 + 恶意软件 |
| Hagezi Light | 国际跟踪器 / 广告 |
| **anti-AD** | **国内广告联盟 / 追踪域名**（主力） |
| AdGuard Chinese adservers | 国内广告服务器补充 |
| ADgk | 国内 App 广告域名补充 |
| 217heidai adblockfilters | 聚合规则补充 |
| VeleSila/yhosts | 国内广告 / 统计 / 恶意域名补充 |
| afwfv/DD-AD | 国内广告域名补充 |

合计 **221,159** 条、1.05 MB，发布在 [blocklist Release](https://github.com/bxy0128/esp-dns-adblock/releases/tag/blocklist)，设备开机自动拉取。

> 解析规则时会跳过所有元素隐藏/脚本注入类规则（`##`、`#?#`、`#$#`、`#$?#`、`#%#` 等），只保留能真正被查询的合法域名；`@@||domain^` 例外规则会连同其子域一起移出，避免误拦。带 `$third-party` / `$important` / `$all` 的规则会按域名纳入，`$domain=`、`$script`、`$popup` 这类限定作用域的规则仍跳过，防止把 `alicdn.com` 等共享 CDN 整站封掉。这样不会把 `baidu.com`、`bilibili.com` 这类根域误加进屏蔽表导致整站被拦。
>
> 国内域名列表实际已接近饱和：叠加 ADgk、AdGuard Chinese、217heidai、yhosts、DD-AD 五个国内补充源，去重后只净增约 3 千条（重叠率 98% 以上）。想追加私藏规则，用命令行传入自己的文件即可：
> `python tools/build_blocklist.py data/blocklist.bin https://你的列表.txt`

> DNS 拦截只能处理"独立广告域名"。抖音、微信、淘宝这类把广告与内容放在同一域名下的场景，DNS 层无法区分，这是所有 DNS 去广告方案的共同上限。

### 加密 DNS（DoH）

默认上游为阿里 DoH（`https://dns.alidns.com/dns-query`）。实测（同一网络）：

| 服务 | 平均延迟 | 稳定性 |
|---|---|---|
| `dns.alidns.com` | ~39 ms | 5/5 成功 |
| `doh.18bit.cn` | 80–1900 ms | 偶发超时 |

18Bit 自带广告过滤，但本机列表已包含 anti-AD 国内规则，双层过滤收益很小，反而拖慢解析，所以默认用阿里。需要时可在面板把 DoH 改成 `doh.18bit.cn`。

> 注意：加密 DNS 默认关闭。开启后所有查询会经过该上游，介意隐私请换成自己的解析器。

## 目录结构

```
src/main.cpp      DNS 服务、面板接口、配网门户、远程更新、OTA
src/page.h        中文面板 HTML
tools/            屏蔽表构建与测试、批量编译脚本
webflasher/       烧录网页 + 四型号固件与 manifest
partitions.csv    4 MB 双 OTA 分区表
```

## 常见问题

- **烧录按钮没反应**：确认桌面版 Chrome/Edge、页面是 HTTPS、数据线支持数据传输
- **报 `Failed to open serial port` / 端口打不开**：串口被其他程序独占（串口监视器、另一个烧录页标签、残留句柄）。拔插一次 USB，关闭占用程序后重试；用 `本地烧录页.bat` 可先看到串口是否被识别
- **刷完没有热点**：① NVS 残留旧凭据让设备直接连了旧网络 → 勾选 Erase 全擦重刷；② 热点名是 `DNSBlock-XXXX`；③ 用 115200 串口看启动日志
- **能连 WiFi 但打不开面板**：多半是固定 IP 末位与已有设备冲突，或填了非法值；按住 BOOT 上电重置后重配
- **面板怎么打开**：用设备 IP（保存配置时页面会直接给出，串口日志也有 `dashboard: http://x.x.x.x`）。`dnsblock.local` 仅作 mDNS 备用，部分 Android 不支持
- **忘记密码**：默认 `admin / 123456`；改过则需擦除 NVS 重刷
- **首次编译报 `Failed to install Python dependencies into penv`**：pioarduino 平台需从 GitHub 拉取依赖，GitHub 不通时会失败。可设置代理，或先把依赖装进 penv：
  `~/.platformio/penv/Scripts/uv.exe pip install --python ~/.platformio/penv/Scripts/python.exe --index-url https://mirrors.aliyun.com/pypi/simple "platformio==6.1.19"`
- **固件余量**：C3 约 98%、C6 约 99%（仅剩 8 KB）、S3 约 91%、ESP32 约 92%。再加功能前先看编译输出；C6 建议后续把 DoH 做成编译开关

## 安全提醒

默认密码 `123456` 仅适合内网。**不要把 80 端口映射到公网**，也不要在不可信网络中开放面板。

## 许可与致谢

MIT License。原始项目：[M-Abozaid/esp32-c3-adblock](https://github.com/M-Abozaid/esp32-c3-adblock)，版权声明见 `LICENSE`。
