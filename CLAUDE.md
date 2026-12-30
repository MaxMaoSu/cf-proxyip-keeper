# cf-proxyip-keeper 实现说明

## 状态与数据流

- 全部状态存 KV 键 `state_v1`：`seed`（候选随机游标）、`rr`（复测轮转指针）、`regions`（地区 → 最多 5 条 `{ip, lat, at}`）、`quarantine`（IP → 过期时间戳）、`spares`（已验证但未入列的备用地址）、`dirty`（待发布的地区）。每轮结束时整份写回；`dirty` 里的地区发布成功才移除。
- 一轮 `runSync` 顺序：复测（2 个已满地区，轮转）→ 补缺（地址最少的地区，先 spares 后抽样）→ 发布 dirty。复测丢了地址的地区当轮就会进补缺。
- 发布是整组替换：GET 记录集（`search_mode=equal`，按 `name === fqdn + '.'` 精确匹配），不存在 POST，内容或 TTL 有变 PUT，完全相同则跳过。默认地区 `sjc` 变更时同时写 `*` 记录。

## 关键决策

- **为什么自己探测而不是用现成数据集**：数据源会停更（cfnew-ipdb 停在 2026-08-19），且第三方映射把 hkg 指向第三方 VPS。自己探测只信证书验证结果。
- **用 TLS 1.2 明文证书当作可用性判据**：edgetunnel 用 proxyIP 时把客户端的 ClientHello 原样转给 `proxyIP:443`，判定地址可用的核心性质是「CF 边缘按 SNI 路由到目标证书」。ClientHello 故意不带 `supported_versions` 和 `key_share`，服务器就只能选 TLS 1.2，Certificate 明文可读，拿到 SAN 与 SNI 比对即可，省掉 TLS 1.3 密钥交换的整套实现。
- **官方 IP 不按探测机房分组**：官方 IP 是任播，从哪个机房连都是连到 CF 边缘；地区只决定记录名和按 GeoIP 城市筛候选。探测机房由 Cloudflare 调度 Cron 决定，代码里不尝试固定。
- **免费版配额**：每轮最多 2 个地区复测（10 次探测）+ 补缺 12 次探测 + 3 次 geo + 最多 6 次华为云请求 + 2 次 KV，约 33 个子请求；并发连接数上限 5（平台上限 6）。改大配额常量前先重新算子请求数。
- **候选游标持久化**：`generateCandidates` 每轮从 KV 的 `seed` 继续，避免每轮重复抽到同一批地址。

## 已知陷阱

- `src/sockets-dial.js` 静态导入 `cloudflare:sockets`，Node 下无法加载。`index.js` 用动态 import 懒加载它，测试通过 `deps.dial` / `deps.probeIp` 注入替身；给 `runSync` 加依赖时保持这种注入方式。
- 探测的 SNI 必须是真实存在且托管在 Cloudflare 上的域名。实测对官方 IP 用不存在的 `*.workers.dev` 子域做 SNI，CF 在证书前直接断开连接；`www.cloudflare.com` 正常返回匹配证书。
- 华为云签名：参与签名的路径必须以 `/` 结尾，实际请求路径不带；查询串按键排序并 `encodeURIComponent`；签名的头是 `content-type;host;x-sdk-date`，`host` 只参与签名，不能也不需要在 `fetch` 里设置 Host 头；日期取值见 `formatSdkDate`（UTC 紧凑时间戳）。
- 华为云记录集列表接口默认模糊搜索，必须带 `search_mode=equal` 并且代码里再按 `name` 带尾点精确比对。
- edgetunnel 的 `解析地址端口` 先查 TXT，有 TXT 就忽略 A。因此这些记录名绝对不要额外配 TXT；另外它洗牌后只取前 8 个地址，5 个正好在范围内。
- 探测失败会进 `quarantine` 24 小时，geo 抽样挑候选时也跳过拉黑地址；测试里如果卡在「没有候选」，先看是不是抽样区间刚好都命中了拉黑表。
- Cron 每轮都会写 KV（`checkedAt`、`lastRun` 在变），免费版 KV 每天 1000 次写，10 分钟一轮约 144 次，留有余量；如果调成每分钟一轮会逼近上限。
- 超时或断连的 socket 在 `probeIp` 的 finally 里先 `reader.cancel()` 再 `socket.close()`；改动时别漏掉，否则 Worker 会报连接泄漏。
