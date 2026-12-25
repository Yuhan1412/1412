# Surge 接入方式（分流到 reloc-revived）

> 结论先说：**CVE 复活机制仍然由 `reloc-revived` 完成，Surge 只负责分流。**
> Surge 自身的 MITM 证书是正常可解析证书，无法发出 CVE-2026-114015 需要的畸形叶证书，
> 所以不存在「纯 Surge 模块、无外部服务」的复活版；这里的方式是：

```text
iPhone 上的 App / locationd
        │  （Surge iOS 作为本地 VPN 接管全部流量）
        ▼
Surge 按 [Rule] 匹配 5 个 RELOC 域名
        │  命中 → 策略 RELOC-Revived（类型 http 的上游代理）
        ▼
Surge 的 Tailscale 策略（iPhone 已加入你的 tailnet）
        │  WireGuard 隧道（同一 tailnet）
        ▼
Mac 上的 Surge（Tailscale 策略 allow-peer-access=true，Tailscale IP 100.x.y.z）
        │  入站到 100.x.y.z:8463 → 本机 127.0.0.1:8463
        ▼
Mac 上的 reloc-revived :8463
        │  畸形叶证书 + 实时抓取的真实 Apple 证书链（MITM，TLS 1.3）
        │  /clls/wloc 响应改写为目标坐标；其它路径透传
        ▼
真实 Apple 定位服务器
```

其它所有流量继续走 Surge 原来的节点/规则；**不需要在 iPhone 上安装 CA 描述文件，也不使用 Surge 的 MITM；不需要另外安装 Tailscale App**（iPhone 和 Mac 的 Surge 各自内置 Tailscale 策略）。

## 一、主配置改动（iPhone Surge）

在 iPhone Surge 当前配置的 `[Proxy]` 加一行（这是当前已配好的形态）：

```ini
[Proxy]
RELOC-Revived = http, <Tailscale IP>, 8463, underlying-proxy=Tailscale
```

- `<Tailscale IP>` 是 Mac 的 Tailscale IP（形如 `100.x.y.z`），换成你的 Mac 实际 Tailscale IP。
- `Tailscale` 是 iPhone 主配置里**已有**的 Tailscale 策略名（示例：`Tailscale = tailscale, section-name=<SECTION-ID>, no-error-alert=true`）；若你的叫别的名字，替换 `underlying-proxy=` 后的值。
- 策略名 `RELOC-Revived` 要和规则/模块参数一致。
- 只在同一 Wi‑Fi 下直连（不用 Tailscale）时，可写 `RELOC-Revived = http, 0.0.0.0, 8463`（将 `0.0.0.0` 替换为实际局域网 IP），即原来的 Wi‑Fi 方案。
- Surge 模块不能新建 `[Proxy]`，所以这一行必须写在主配置里（托管配置可用本地覆盖 / detached profile）。
- **为什么不用 `tailscale serve` / 独立 Tailscale 客户端**：iPhone 与 Mac 的 Surge 都有 Tailscale 策略，iPhone 直接经 Tailscale 隧道访问 Mac 的 Tailscale IP 即可。

## 二、Mac 端 Surge 的 Tailscale 设置

Mac 的 Surge 主配置里配置对应的 `[Tailscale <SECTION-ID>]`（`interactive-login = true`）。要在 Mac 的 Tailscale 节点上接收来自 iPhone 的入站连接，需要：

```ini
[Tailscale <SECTION-ID>]
interactive-login = true
allow-peer-access = true

[Rule]
# 让到 Mac 自己 Tailscale IP 的连接走 DIRECT，Surge 会将其转交 127.0.0.1 上的本地服务
IP-CIDR,<Tailscale IP>/32,DIRECT,no-resolve
```

- `allow-peer-access = true` 需要 Surge Mac 6.11.0+（iPhone 端对应 6.0.0+）；开启后，其他 tailnet 节点连到 Mac 的 `100.x.y.z` 的 TCP/UDP 会经规则匹配后交给本机 `127.0.0.1` 上的服务。`reloc-revived` 默认监听 `0.0.0.0:8463`，所以可达（选点页 `:8464` 同理）。
- `IP-CIDR,<Tailscale IP>/32,DIRECT,no-resolve` 放在 Mac `[Rule]` 顶部，确保到本机 Tailscale IP 的连接不会被 Mac 的 `FINAL,Proxy` 等规则送到别的节点。
- `allow-peer-access` 会让同一 tailnet 内可见的节点访问 Mac 本机服务；个人 tailnet 可以接受，或用 Tailscale ACL / Surge `SRC-IP` 规则限制来源（见「限制与安全」）。
- Mac 上不需要装独立 Tailscale App，也不需要 `tailscaled`；保持 Surge Mac 运行且 Tailscale 节点在线即可。
- 如何查看 Tailscale IP：Surge Mac 仪表盘 Tailscale 策略详情，或 Tailscale 管理后台 Machines 列表。

## 三、在 Surge 中启用规则（模块或内联）

模块方式：把本目录的 `reloc-revived.sgmodule` 传到 iPhone 安装并启用，模块参数 `policy` 保持默认 `RELOC-Revived`。模块会在规则列表最前插入 5 条 `DOMAIN` 规则。

也可以不用模块，直接把下面 5 条规则放到 iPhone `[Rule]` 顶部（必须排在 `FINAL` 和任何 `DOMAIN-SUFFIX,apple.com,...` 之前）：

```ini
DOMAIN,gs-loc.apple.com,RELOC-Revived
DOMAIN,gs-loc-cn.apple.com,RELOC-Revived
DOMAIN,gsp-ssl.ls.apple.com,RELOC-Revived
DOMAIN,bluedot.is.autonavi.com,RELOC-Revived
DOMAIN,bluedot.is.autonavi.com.gds.alibabadns.com,RELOC-Revived
```

> 以上内联规则与安装模块二选一即可（同时保留也只是重复命中同一策略，无害）。

## 四、必须同时做的清理

- **停用/删除旧 WLOC 模块**（`Apple WLOC 定位修改` / `wloc.sgmodule` 等）：旧模块依赖 Surge MITM + CA，在 iOS 27 上会握手失败，而且会抢先把这些域名纳入 MITM。
- 检查 Surge `[MITM]` 的 `hostname`：**不要包含**这 5 个域名（旧的 `gs-loc.apple.com, ...` 删掉）；MITM 主开关不要求开启。
- iPhone **设置 → Wi‑Fi → 当前网络 → 配置代理** 改回 **关闭**（改由 Surge VPN 接管；不要再保留手动代理）。
- 保持 Mac 上的 `reloc-revived` 运行并监听 `0.0.0.0:8463`（以及选点页 `0.0.0.0:8464`）；Mac 不能睡眠（建议接电源并开启「防止自动进入睡眠」）。Mac 的 Surge + Tailscale 策略要保持在线。

## 五、Tailscale 方式说明（出门 / 蜂窝网络也能用）

- **当前形态**：iPhone 与 Mac 的 Surge 各自运行一个 `tailscale` 策略节点，登录同一个 tailnet。`RELOC-Revived` 通过 `underlying-proxy=Tailscale` 使用 iPhone 的 Tailscale 策略连到 Mac 的 `<Tailscale IP>:8463`。在 Wi‑Fi 和蜂窝网络下都走同一条链路（Tailscale 会自动选直连/中继）。
- Surge Tailscale 策略默认 `auto-add-magic-dns-rule = true`，会自动将 MagicDNS 后缀和可见 peer 的 IP 路由到该策略；所以选点页可直接访问 `http://<Tailscale IP>:8464/`。若访问不到，在 iPhone `[Rule]` 加 `IP-CIDR,<Tailscale IP>/32,Tailscale,no-resolve`。
- 如果 Mac 端**不运行 Surge**：在 Mac 安装官方 Tailscale 并加入同一 tailnet，保证 `reloc-revived` 监听 `0.0.0.0:8463`（若使用 `tailscaled --tun=userspace-networking`，需 `tailscale serve --tcp=8463 tcp://127.0.0.1:8463` 与 `tailscale serve --tcp=8464 tcp://127.0.0.1:8464`）；iPhone 侧写法不变（`underlying-proxy=Tailscale` 或新建的 `RELOC-Tailnet` 策略名）。
- 若 iPhone 的 Tailscale 策略是新建的，可在策略编辑器里交互登录（`interactive-login = true`），或用 `auth-key = tskey-auth-...` 登录；`auth-key` 不要发给别人。配置里 `interactive-login = true` 只是引用本机登录状态，不会把身份同步给他人。

## 六、验证

1. iPhone 打开 Surge（VPN 开启），确认 Tailscale 策略在线（Surge 仪表盘能看到本机 Tailscale 节点已连接）。
2. 在 iPhone Safari 打开选点页：`http://<Tailscale IP>:8464/`（同一 Wi‑Fi 直连方案将 `0.0.0.0` 替换为实际局域网 IP 后访问 `http://0.0.0.0:8464/`）；能打开说明 Surge → Tailscale → Mac Surge → `reloc-revived` 链路正常。
3. 用选点页选好目标坐标并点「储存到设备」。
4. 触发一次定位请求（打开地图 / 关闭再打开定位服务，或按原流程刷新定位）。
5. 看 Mac 上的 `reloc-revived.log`，应出现：

   ```text
   CONNECT gs-loc.apple.com:443: 使用畸形证书 MITM（真实证书链 2 张）
   MITM gs-loc.apple.com: 握手成功 TLS 1.3 / TLS_AES_128_GCM_SHA256（SNI "gs-loc.apple.com"）
   RELOC 已改写 gs-loc.apple.com/clls/wloc: 目标 lon=... lat=... acc=...
   ```

6. 如果 iPhone 的 Surge 开启了 HTTP API / 外部控制，可在 Mac 上用 `surge-cli --remote <iPhone-IP>:6170 --password-stdin rule explain gs-loc.apple.com` 确认 `Final policy: RELOC-Revived (HTTP)`、`Underlying proxy chain: RELOC-Revived -> Tailscale`；`http probe http://<Tailscale IP>:8464/healthz RELOC-Revived` 可验证代理链路（200）。
   - 注意：`http probe https://gs-loc.apple.com/... RELOC-Revived` 的探测客户端 TLS 栈不支持畸形证书，会报证书解码错误，但日志仍会出现 `CONNECT gs-loc.apple.com:443: 使用畸形证书 MITM`，说明路由已生效；真正定位由系统的 `locationd` 完成，它的 BoringSSL 会跳过畸形叶。
7. 同一 Wi‑Fi 与蜂窝网络各测一次；Wi‑Fi 下手动代理保持关闭。

## 七、限制与安全

- **仍需要运行 `reloc-revived` 的设备**：Mac（当前方案）、VPS 或路由器；不是纯单手机方案。
- Mac 必须开机、不休眠，并保持 `reloc-revived` 与 Surge Mac 运行；Mac 上的 Surge Tailscale 策略或 `reloc-revived` 停止后，命中的 RELOC 域名会请求失败，恢复后重新刷新定位即可。
- `allow-peer-access = true` 会在 tailnet 内开放 Mac 本机服务：任何能看到该节点的 tailnet 节点都可连接 Mac 的 `100.x.y.z` 上的本地服务（包括 `reloc-revived:8463/8464` 与其它监听 `0.0.0.0` 的服务），Surge 规则可进一步限制（例如用 `SRC-IP` 只允许你的 iPhone Tailscale IP，或用 Tailscale ACL）。不要把 `reloc-revived` 直接暴露公网（无鉴权）。
- 若不用 Tailscale、走公网 VPS 部署：务必配合 WireGuard/Tailscale/防火墙白名单，不要把 `8463/8464` 裸奔在公网。
- `reloc-revived` 只改写 `/clls/wloc` 的 200 响应；未保存坐标或改写失败时原样透传；只影响 Wi‑Fi/基站网络定位，不影响 GPS。
- 仅用于你拥有或获授权的设备；已修复 CVE 的系统（iOS/iPadOS 27.3.1、18.7.13、17.7.12 及之后）不可用。
