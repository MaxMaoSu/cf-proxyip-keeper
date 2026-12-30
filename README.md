# cf-proxyip-keeper

一个 Cloudflare Worker：自己探测 Cloudflare 官方 IP 段里能当「反代 IP」（proxyIP）用的地址，每个地区保留 5 个，写进华为云 DNS 的 `<地区>.proxyip.<域名>` 和 `*.proxyip.<域名>` 记录，给 edgetunnel 这类 Worker 当默认反代域名用。

## 解决什么问题

- 不再依赖第三方维护的 `proxyip.cmliussss.net` 映射。这份映射里香港机房指向的是第三方 VPS 池，自己在官方 IP 里探测就能让每个地区都用 Cloudflare 官方地址。
- 只在在用的地址失效时才重新扫描，平时每轮只复测现有地址，失效才补。
- 只依赖公开的官方 IP 段和免费 GeoIP 接口，不依赖 cfnew-ipdb 等第三方实测数据。

## 安装

前置条件：

- Cloudflare 账号，Workers 免费版即可
- 一个域名的权威 DNS 托管在华为云云解析（公网域名），拿到云解析的 zone_id
- 华为云 IAM 用户的 AK/SK，具备该域名的 DNS 读写权限
- Node.js 20+（只用来跑测试）

```bash
npm install -g wrangler
wrangler kv namespace create STATE
```

把输出的 KV id 和华为云 zone_id 填到 `wrangler.toml`，并把 `RECORD_SUFFIX` 改成你的域名后缀（例如 `proxyip.example.com`）：

```bash
wrangler secret put HUAWEI_AK
wrangler secret put HUAWEI_SK
wrangler secret put TOKEN
wrangler deploy
```

部署后先手动跑一轮看结果。首次运行所有地区都是空的，每次 `/sync` 只补一个地区，多调几次把 13 个地区填满：

```bash
curl "https://cf-proxyip-keeper.<你的子域>.workers.dev/sync?token=<TOKEN>"
curl "https://cf-proxyip-keeper.<你的子域>.workers.dev/status?token=<TOKEN>"
```

## 接入 edgetunnel

edgetunnel 的默认反代域名写死在 `_worker.js` 里（`${request.cf.colo}.${特征码字典[0]}.${特征码字典[1]}SsSs.nEt`）。两种接法：

1. fork 一份 edgetunnel，把这段后缀改成你的域名，让它拼出 `<colo>.proxyip.example.com`，再部署。
2. 不改代码，在 Worker 环境变量里设 `PROXYIP=<地区>.proxyip.example.com`。这样失去按落点机房自动选地区的能力，而且会关闭失败后的直连兜底。

## 架构

```
Cron Trigger（每 10 分钟）
  ├─ 复测：轮转选 2 个已填满的地区，逐个探测其 5 个地址
  │    └─ 失败的移出并拉黑 24 小时，地区标记为待更新
  ├─ 补缺：选地址最少的地区
  │    ├─ 先复测之前探测通过但没排上的备用地址（spares）
  │    ├─ 不够时从官方 15 个 IPv4 段随机抽 300 个候选
  │    ├─ 用 ip-api 批量查归属地，只留下属于该地区的
  │    └─ 逐个探测，通过的在 5 个名额内入列，多出的进 spares
  └─ 发布：对 IP 有变化的地区整组替换华为云 DNS 的 A 记录；默认地区同时更新 * 记录
```

探测方式：在 Worker 里用 `cloudflare:sockets` 连候选 `IP:443`，发 TLS 1.2 ClientHello（SNI 为 `PROBE_HOSTNAME`），拿到服务器明文证书后校验 SAN 是否匹配该域名。匹配说明这个地址是 Cloudflare 边缘且按 SNI 正确路由，这正是 edgetunnel 需要的性质。

## 目录结构

```
src/index.js        入口：scheduled / fetch、每轮编排、KV 状态
src/probe.js        探测流程与并发控制
src/tls12.js        TLS 1.2 ClientHello 构造与握手消息解析
src/x509.js         证书 DER 解析，提取 SAN dNSName
src/candidates.js   官方 15 个 IPv4 段与随机候选生成（带持久游标）
src/regions.js      地区清单与 GeoIP 城市匹配规则
src/huawei.js       华为云 DNS SDK-HMAC-SHA256 签名与记录集增改
src/sockets-dial.js Workers 的 cloudflare:sockets 拨号器（测试不加载）
test/               node:test 单元测试与测试证书
scripts/node-dial.mjs       Node 版拨号器，供本地实测用
scripts/live-probe.mjs      对单个 IP 跑一次真实探测
```

## 常用场景

```bash
npm test                                              # 跑全部单测
node scripts/live-probe.mjs 162.158.92.50 www.cloudflare.com   # 本机实测一个官方 IP
wrangler tail                                         # 看线上日志
curl "https://<worker>/status?token=<TOKEN>"          # 看各地区 IP、上次运行摘要
```

## 配置与参数

| 名称 | 类型 | 必需 | 默认 | 说明 |
|---|---|---|---|---|
| `STATE` | KV 绑定 | 是 | 无 | 状态存储 |
| `HUAWEI_AK` / `HUAWEI_SK` | Secret | 是 | 无 | 华为云 IAM AK/SK |
| `TOKEN` | Secret | 是 | 无 | `/sync` 与 `/status` 的访问令牌 |
| `RECORD_SUFFIX` | Var | 是 | 无 | 记录后缀，记录名为 `<地区>.proxyip.example.com` |
| `ZONE_ID` | Var | 是 | 无 | 华为云云解析域名 zone_id |
| `PROBE_HOSTNAME` | Var | 否 | `www.cloudflare.com` | 探测握手用的 SNI，必须是真实托管在 Cloudflare 上的域名 |
| `TTL` | Var | 否 | `120` | A 记录 TTL（秒） |
| `MAX_FILL_PROBES` | Var | 否 | `12` | 每轮补缺最多新探测的候选数 |
| `GEO_API` | Var | 否 | ip-api 批量接口（HTTP） | GeoIP 接口地址 |

地区清单写在 `src/regions.js`：hkg、sin、tpe、nrt、icn、lax、sjc、sea、iad、fra、lhr、ams、cdg。`*` 记录跟随 sjc。

## 错误与边界

- GeoIP 查询失败或限流：本轮补缺中止，摘要里记错误，游标仍推进，下一轮继续。
- 华为云 API 失败：地区保留在 dirty 列表里，下一轮重试发布；已成功的其他地区不受影响。
- 探测超时 2.5 秒，单次最多 5 路并发；单轮子请求数上限估算约 33，低于免费版 50 的限制。
- 失败地址 24 小时内不会被再次探测。
- 只增改 `RECORD_SUFFIX` 下由它自己命名的记录；从 `regions.js` 删地区不会自动删旧记录，需要去华为云控制台手工清理。

## 限制与假设

- Workers 免费版单次 CPU 上限 10 毫秒。代码只解析很小的内存数据，正常远低于该值；如果以后加功能导致超限，先减少 `SAMPLE_SIZE`（代码常量 300）或升级套餐。
- 每轮只补一个地区，首次部署把 13 个地区填满需要若干个 10 分钟周期；小城市（如 sin 只有约 228 个官方地址）匹配概率低，需要更多轮。
- 地区按 IP 的 GeoIP 城市归类；探测发生在 Cloudflare 调度 Cron 的机房，无法指定。官方 IP 是全球任播，从各机房连原理一致，按一个探测点维护即可。
- 只能用于 Cloudflare 托管的目标站：官方 IP 靠 SNI 路由到 CF 站点，非 CF 目标本来就不该走反代。
- 官方 IP 是否仍能当反代随 Cloudflare 调整而变，靠每轮复测发现失效。
- GeoIP 使用 ip-api.com 免费接口（仅 HTTP、限非商用），被限流或封禁时换 `GEO_API` 即可，字段沿用 `status,countryCode,regionName,city,query`。
- 只支持 IPv4。
