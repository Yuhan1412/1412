# Reloc (SSL By Pass)

基于 **CVE-2026-114015 畸形叶证书绕过** 与 **Apple 网络定位（`/clls/wloc`）响应改写** 的独立 Go 代理工具，纯标准库实现，无第三方依赖。

- **HTTP CONNECT 代理**（默认 `0.0.0.0:8463`）：仅对指定定位域名执行 MITM，其余流量直接隧道转发；
- **Web 选点页与设置 API**（默认 `0.0.0.0:8464`）：支持地图选点、搜索、精度与随机扰动设置、查询与清除；
- **零客户端证书**：iPhone 无需安装 CA 描述文件，也无需配置代理模块或快捷指令；
- **纯 Go 标准库**：单个二进制即可运行，支持普通代理、Surge 分流与 Linux 透明模式。

> [!WARNING]
> 仅限用于你拥有或获明确授权的设备与网络。使用前请先确认下方「适用范围」。

## 适用范围

| 系统版本 | 可用性 |
| --- | --- |
| 未修复 CVE-2026-114015 的 iOS / iPadOS（如 iOS 26.x、27.0–27.3 及更早） | ✅ 预期可用 |
| 已修复版本：iOS / iPadOS **27.3.1**、**18.7.13**、**17.7.12** 及之后（含对应 macOS） | ❌ 不可用（TLS 握手会被拒绝） |
| 未修复 CVE 的 macOS（本机实测验证） | ✅ 已实测 |

- 仅修改 **Wi‑Fi / 基站网络定位**（`gs-loc` 返回值），**不是 GPS 硬件定位**；室外 GPS 信号强时仍会回到真实位置。
- 该工具利用系统证书解析漏洞进行 MITM，不是“破解证书固定”；已修复系统无法通过配置绕过。
- 仅拦截下列 5 个 Apple 定位相关域名，且仅改写 `/clls/wloc` 的 HTTP `200` 响应。

```text
gs-loc.apple.com
gs-loc-cn.apple.com
gsp-ssl.ls.apple.com
bluedot.is.autonavi.com
bluedot.is.autonavi.com.gds.alibabadns.com
```

## 快速开始

需要 **Go 1.22+**。

```sh
go build -o reloc-revived .
go test ./...
./reloc-revived
```

启动后终端会打印本机局域网 IP 及操作提示，默认监听：

- `0.0.0.0:8463`：代理端口（透明模式下为 TLS 监听端口）
- `0.0.0.0:8464`：选点页与设置 API 端口

## 使用方式

### 方式一：iPhone Wi‑Fi 手动代理

1. 让 iPhone 与运行 `reloc-revived` 的电脑处于同一 Wi‑Fi（关闭 VPN / iCloud 专用代理）。
2. iPhone：**设置 → Wi‑Fi → (i) → 配置代理 → 手动**
   - 服务器：电脑局域网 IP（见启动日志）
   - 端口：`8463`
   - 认证：关闭
3. Safari 打开 `http://<电脑局域网 IP>:8464/`（或 `http://reloc.setup/`，**必须用 http**）。
4. 在地图选点、搜索或手动填经纬度，按需设置精度（米）与扰动半径（米，`0` 为关闭），点击 **「储存到设备」**。
5. **刷新定位**：关闭「定位服务」→ 开启飞行模式（确认 **Wi‑Fi 和蓝牙均已关闭**）→ 等待约 10 秒 → 关闭飞行模式 → 等待代理恢复 → 重新开启「定位服务」。
6. 使用结束后将「配置代理」改回关闭；点击选点页 **「清除 / 恢复真实定位」** 可立即恢复原样透传。

### 方式二：Surge 分流 + 本代理（推荐，支持蜂窝网络）

Surge 生成的是正常证书，无法直接发出 CVE-2026-114015 所需的畸形叶证书；正确方式是由 Surge 负责分流，将上述 5 个域名转发给 `reloc-revived` 处理。Surge 无需开启 MITM 或安装 CA。

1. **启动服务**
   在 Mac / 服务器上运行 `./reloc-revived`（默认监听 `0.0.0.0:8463` 与 `0.0.0.0:8464`）。
2. **（仅跨网络 / 蜂窝网络）开启 Mac 端 Tailscale 入站**
   若两端通过 Surge 内置 Tailscale 策略加入同一 tailnet，在 Mac 端配置中：
   - 对应 `[Tailscale ...]` 段添加 `allow-peer-access = true`；
   - `[Rule]` 顶部添加 `IP-CIDR,<Tailscale IP>/32,DIRECT,no-resolve`。
3. **在 iPhone 端 `[Proxy]` 添加上游策略**
   - 同一局域网直连（实际使用时将 `0.0.0.0` 替换为可访问的局域网 IP）：
     ```ini
     RELOC-Revived = http, 0.0.0.0, 8463
     ```
   - Tailscale 跨网络访问（Wi‑Fi / 蜂窝通用）：
     ```ini
     RELOC-Revived = http, <Tailscale IP>, 8463, underlying-proxy=Tailscale
     ```
4. **添加分流规则**（二选一）
   - 安装并启用 [`surge/reloc-revived.sgmodule`](surge/reloc-revived.sgmodule)；
   - 或在 iPhone `[Rule]` 顶部手动添加 5 条 `DOMAIN` 规则，策略指向 `RELOC-Revived`。
5. **清理冲突配置**
   - 停用旧的同类定位模块，确保 `[MITM] hostname` 不含上述 5 个域名；
   - 将 iPhone **设置 → Wi‑Fi → 配置代理** 改回 **关闭**。
6. **选点与验证**
   - Safari 打开 `http://0.0.0.0:8464/`（把 `0.0.0.0` 替换为实际 IP；Tailscale 方案用 `http://<Tailscale IP>:8464/`），保存坐标并刷新定位；
   - 检查 `reloc-revived.log`，出现 `使用畸形证书 MITM` 与 `RELOC 已改写` 即表示生效。

完整 Tailscale 配置、排查命令与安全说明见 [`surge/README.md`](surge/README.md)。

### 方式三：透明模式 / ARP 欺骗（Linux）

无需在 iPhone 上设置代理，可配合 `CVE-2026-114015/arpspoof` 助手使用（需 Linux、root、`iptables` / `ettercap` / `arping`）：

```sh
go build -o reloc-revived .
ln -sf "$PWD/reloc-revived" /usr/local/bin/google_server

cd ../CVE-2026-114015
sudo ./arpspoof/arpspoof-mitm.sh -t <iPhone 的 IPv4>
```

- 助手将手机 TCP 443 重定向到本机 `8463`，并拒绝 UDP 443（促使 HTTP/3 回退到 TCP）；仅支持 IPv4。
- 透明模式读取 TLS ClientHello SNI：命中目标域名则 MITM，其余域名按 SNI 直通源站，无 SNI 直接关闭。
- 选点页仍通过 `http://<电脑局域网 IP>:8464/` 访问。

## 命令行参数

| 参数 | 默认值 | 说明 |
| --- | --- | --- |
| `-addr` | `0.0.0.0:8463` | 代理监听地址（透明模式下为原始 TLS 监听地址） |
| `-ui` | `0.0.0.0:8464` | 选点页与设置 API 独立监听地址；传空字符串可关闭 |
| `-state` | `reloc-state.json` | 目标坐标持久化 JSON 文件路径 |
| `-transparent` | `false` | 透明模式：按 TLS ClientHello SNI 选择 MITM 或直通 |
| `-control` | `false` | 对照调试模式：发送可解析的自签名叶证书（正常系统会拒绝） |
| `-lan-ip` | 自动检测 | 手动覆盖用于日志提示与页面域名识别的局域网 IP |

## 设置 API 与状态文件

接口支持 `GET` 与 `OPTIONS` 预检，返回 `application/json` 及 `Access-Control-Allow-Origin: *`。

| 请求 | 说明 |
| --- | --- |
| `/reloc-settings/save?lon=113.94114&lat=22.544577&acc=25&randomRadius=0` | 保存坐标（`action` 缺省或为 `save`）；支持 `lon/longitude`、`lat/latitude`、`acc/accuracy`，省略 `randomRadius` 时保留原值 |
| `/reloc-settings/save?action=query` | 查询当前坐标；未设置时返回 `{"success":false,"error":"无已保存的坐标"}` |
| `/reloc-settings/save?action=clear` | 清除坐标并恢复透传 |

- 可直接访问 `-ui` 端口（`/`、`/index.html`、`/healthz`、`/reloc-settings/save`）；
- 经代理以明文 HTTP 访问 `reloc.setup`、`reloc.local`、`reloc`、`localhost`、`127.0.0.1` 或本机局域网 IP 时同样本地返回；
- 经代理 MITM 访问 `https://gs-loc.apple.com/reloc-settings/save` 或 `https://gs-loc-cn.apple.com/reloc-settings/save` 时也会本地应答。

状态文件（`reloc-state.json`）示例：

```json
{
  "longitude": 113.94114,
  "latitude": 22.544577,
  "accuracy": 25,
  "randomRadius": 0,
  "updatedAt": "2026-12-23T03:58:31.123+08:00"
}
```

## 工作原理

1. **畸形叶证书链**：对目标域名建立 TLS 时返回 `[malformedLeaf, ...originChain]`：
   - 第 0 张仅在 outer `SEQUENCE` 内保留 `TBSCertificate`（含 RSA 2048 公钥），省略 `signatureAlgorithm` / `signatureValue`；BoringSSL 可读取公钥完成握手，未修复的 Apple Security 会跳过该证书；
   - 第 1 张起为实时从真实源站抓取的证书链（缓存 1 小时），系统跳过第 0 张后将真实证书当作 leaf 校验通过。
2. **HTTP/1.1 转发**：剥离 hop-by-hop 头并每次新建源站连接（`DisableKeepAlives`），避免 Apple 边缘快速断开空闲连接导致 `POST /clls/wloc` 偶发 `502`。
3. **Protobuf 响应改写**：仅处理 `/clls/wloc` 的 `200` 响应（若为 gzip 则解压后输出并移除 `Content-Encoding`）：
   - 帧结构为 `8 字节头 + 2 字节大端长度 + payload + 尾部`（先试常用偏移，再回退 raw protobuf 扫描）；
   - 改写 Wi‑Fi 记录（顶层 field 2 → field 2 位置）与基站记录（顶层 field 22/24 → field 5 位置）中的 `lat × 1e8`、`lon × 1e8` 与 `accuracy`；
   - 若 `randomRadius > 0`，每次响应在半径内做一次均匀圆盘随机偏移；
   - 未保存坐标、源站非 `200` 或解析失败时均**原样透传**。

### 测试与实测

`go test ./...` 涵盖以下测试：

- `reloc_test.go`：帧 / Wi‑Fi / 基站 / 负坐标 / gzip / 非零偏移 / 扰动 / 畸形叶与对照组单元测试；
- `server_test.go`：设置 API、持久化、HTTP 代理端到端测试、SNI 解析与透明模式测试；
- `reloc_diff_test.go`：可选差分测试（若存在 `../wloc/dist/wloc.js` 与 `jsc`，会逐字节比对 Go 与 JS 输出，否则自动跳过）。

已在 **macOS 27.2.1**（未修复 CVE）上完成 CFNetwork 与真实 `/clls/wloc` 请求验证：畸形叶模式正常握手并改写坐标（`-control` 对照模式被系统拒绝）；`randomRadius=500`、清除后透传及 `gs-loc-cn.apple.com` 改写均符合预期。

## 项目结构

```text
reloc-revived/
├── main.go              # 参数解析、服务启动与终端提示
├── attacker.go          # RSA 2048 密钥、畸形叶 / 对照叶生成
├── reloc.go             # Protobuf 帧解析与坐标改写
├── server.go            # 证书链缓存、CONNECT / 明文代理、MITM 与透明模式
├── clienthello.go       # TLS ClientHello 读取与 SNI 解析
├── settings.go          # 状态持久化与 /reloc-settings/save API
├── page.go              # 内嵌选点页与独立 UI 端口路由
├── web/index.html       # 选点页面（Leaflet CDN + OSM + Nominatim）
├── surge/               # Surge 分流模块与说明（reloc-revived.sgmodule / README.md）
├── *_test.go            # 单元、E2E 与可选差分测试
├── LICENSE              # AGPL-3.0
├── NOTICE.md            # 来源与署名说明
└── README.md
```

## 注意事项与限制

- **已修复系统不可用**（iOS/iPadOS 27.3.1 / 18.7.13 / 17.7.12 及之后）；可用 `-control` 快速验证设备是否仍受漏洞影响。
- **无鉴权**：代理、页面与 API 默认监听 `0.0.0.0` 且无认证，请勿直接暴露至公网；不可信网络请改用 `127.0.0.1` 配合隧道或防火墙访问。
- **外网依赖**：选点页地图与搜索依赖 unpkg（Leaflet 1.9.4）、OpenStreetMap 与 Nominatim；不可达时仍可手动填写经纬度保存。
- **定位范围**：仅影响 Wi‑Fi / 基站网络定位，刷新时请确保飞行模式下 Wi‑Fi 与蓝牙均已关闭。

## 许可与致谢

- **CVE-2026-114015**：思路与公开 PoC 来自 [acheong08/CVE-2026-114015](https://github.com/acheong08/CVE-2026-114015)，`attacker.go` 为独立 Go 实现。
- **上游算法来源**：响应改写逻辑移植自 `Yu9191/wloc`（AGPL-3.0）。本项目整体按 **AGPL-3.0** 分发，详见 [LICENSE](LICENSE) 与 [NOTICE.md](NOTICE.md)。
- **参考资料**：[Apple iPadOS 17.7.12 安全公告](https://support.apple.com/en-us/150284)、[iOS/iPadOS 27.3.1 安全公告](https://support.apple.com/en-us/150281)、[Supernetworks writeup](https://www.supernetworks.org/pages/blog/never-a-boring-ssl)、[acheong08/apple-corelocation-experiments](https://github.com/acheong08/apple-corelocation-experiments)。
