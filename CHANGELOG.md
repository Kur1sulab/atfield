# 更新日志

本仓有两个实现，版本线各自独立：

| 实现 | 当前位置 | 版本 |
|---|---|---|
| Python | 仓库根（`atfield/`） | `v1.1.x` |
| Go | `go/`（跨平台单二进制） | `0.2.3-go` |

切换的唯一验收标准写在 [`go/MIGRATION.md`](go/MIGRATION.md)：**同一份事件流喂进去，
两版告警集合逐条一致**（字段名、判定顺序、reasons 数组顺序全部一致）。

---

## Go `0.2.5-go` — 2026-12-04

### 新增 · 浅色档（纸本）

- 纸 `#f6f4ef` / 抬层 `#fbfaf7` / 墨 `#12141a`；线 `rgba(18,20,26,.16)`；
- 套色改 `multiply .22`（纸上叠印是减法），中文字标仍零字距、偏移 .6px；
- 刻线改黑 7%，仍只落空态、分隔与侧栏；无阴影无渐变；
- 侧栏加 1px 两态开关（localStorage `atfield.theme`），默认深色；
- 对比度实测：墨 16.75:1、次级 7.49:1、小字 5.12:1；证据字段与平台差异面板原样保留。
## Go `0.2.4-go` — 2026-12-04

### 变更 · Web UI 按 logo 视觉语言重设计

按整只翅膀量出的 8 条规则（`go/internal/webui/BRAND-LANGUAGE.md`）重排界面：

- 刻线跟着结构走，只用横/竖 1px 线；实心核→网点缘对应 ink 三档密度；
- 红在上沿、绿在下沿（图上顶缘红线、下缘绿线）；黑缝当结构，用 `gap:1px` 透底，不做投影；
- 方头刀口：圆角只留 2px / 面板 4px；网点只落留白，实测占视口 3.16%、着墨 0.49%；
- 字标中文偏移 .6px、悬停 2px，全站唯一过渡；证据字段与 Win/macOS/Linux 平台差异原样保留。

顺带修：侧栏由「整页高」改 `height:100vh`，连接状态与主题切换不再被顶到页底。
## Go `0.2.3-go` — 2026-12-04

### 变更 · Web UI 改为 Wing 设计语言（品牌字标，不搬别人的标志）

- 三档底色 / 三档文字 / 1px 线 / 圆角 2-6-10；数字（计数、哈希、时间、端口）等宽 tabular-nums；
- 状态收敛成「蓝点 / 绿点 / 红点+左沿 / 虚线未知 / 1px 方头进度线」，替掉转圈与琥珀警告；
- 品牌位是「心之壁」字标 + 套色微偏（汉字笔画密，偏移压到 .6px、`opacity .14`），
  **删掉了此前贴上去的 Hermes 翅膀**（图形与素材一并删除）；
- 新增 `TestBrandWordIsLocalNoWing`：不许出现 wing 资源/`--wing-mask`/`mask-mode`，且品牌位必须是真文本字标；
  `TestNoExternalAssets` 原样保留（离线可装、零 CDN）。
## Go `0.2.2-go` — 2026-12-04

### 新增 · HTTP 契约对拍（路由 / 方法 / 状态码 / 顶层字段）

此前 `parity` 只比规则层 Finding（100% 对齐），HTTP 契约层是空的：Python 77 条路由对
Go 22 条，谁跟谁不同没人知道。这轮把契约层做成能跑、能给数字、能报红的东西。

- 新增 `go/internal/apicontract`（观测 / 比对 / 汇总判据）与 `go/cmd/parity` 的契约模式
  （`-contract-mode`）。Python 侧起临时 data_dir 的夹具进程，Go 侧 httptest，
  不碰主机采集、不需要 root。
- 比对五件事：路由存在性、HTTP 方法、状态码、JSON 顶层键集合、`report.md` 的段落标题。
  写操作端点（respond / firewall / decoy / updates / users 等）显式不纳入，跑一次会真改主机状态；
  `answer`（Python 无此端点）与 `stream`（SSE 长连接）登记为不可对拍，原因随输出打印。
- **真实数字**：Python 82 条 / Go 28 条（`/api/firewall/` 前缀分发展开为 5 个动作）；
  交集 24，仅 Python 58，仅 Go 4。端点级 `aligned 11 / 19`，检查项 `86 / 95`，
  字段 `62 / 137`。差 8 处：`audit/verify`（GET+POST）、`auth/me`、`barrier`、
  `governance`、`report.md` 段落、`selftest` 方法面、`version`。
- 差异清单写进 `go/MIGRATION.md` 6.1 节，含每处的具体缺键。有差异时退出码 2，不静默当通过。
- 测试带反向用例：故意给 Go 加一个键必须报红并点名该键；不可对拍项必须登记而不是丢弃。
## Go `0.2.1-go` — 2026-12-03（Web 为入口）

哥哥拍板：**心之壁以 Web 为入口**（设计稿原写「不以 Web 控制台为入口」作废）。

### 新增
- `GET /api/answer`：答复卡 JSON（`{"ok":true,"card":{...}}`），与 CLI `--answer` 共用 `answercard.FromStore`，终端与浏览器是同一张卡
- `GET /api/report.md`：答复卡 Markdown 导出，响应头与 Python 版同契约（`text/markdown` + `attachment; filename="atfield-report-<ts>.md"`）
- `POST|GET /api/selftest`：跑一次采集通道自检（只读 Probe，不落库），逐通道给可用性 + 不可用原因，单通道 8s 硬超时、并发度 4

### 修复
- **登录遮罩挡住整个页面**：`.login { display: grid }` 的优先级高于 UA 的 `[hidden] { display: none }`，`hidden=true` 时仍渲染 → 补 `.login[hidden] { display: none }`。这是「Web 打开像一堵登录墙」的真因
- **顶栏两个摆设按钮**：`自检（不可用）` / `报告（不可用）` 改为真实动作（通道自检 / 导出答复卡），`UI 禁摆设` 铁律
- **主按钮对比度 3.81:1 → 5.14:1**：深色主题 `--inverse-text` 原为 `#0b0c0e`（画在 `--accent-fill #0b6bd6` 上只有 3.81:1），改为 `#ffffff`

### 变更
- **盲区页去重**：`/api/barrier` 的盲区与 `/api/overview.collectors` 的不可用通道本是同一段 EndpointSecurity 报错，页面上却列了两遍；现在缺口按 `墙|类型|原因` 去重，原因文字与缺口完全相同的条目也不再列第二次；两个面板改名为「采集与判定缺口」「缺原始引用的条目」，内部那层重复的「盲区」小标题删掉
- **进程名乱码**：`lsof` 把非打印字节写成 `\xHH`（`process` 字段因此是 `\uFFFD\x93\x94`），证据行显示成 `◆\x93\x94 → 8.8.8.8`；显示层加 `cleanLabel()` 清掉 `\xHH` 与 U+FFFD，主体为空时降级成「未知进程 → …」。**没有动 collector 字段**——`network_darwin.go` 里写明该字段需与 Python 版逐字段对拍，要修得两版一起修
- **采集通道条目用中文名**：`privileged` → 「特权事件」（沿用 `CN.collector` 映射），不再把内部 id 当标题
- **回执「总材料」**：`normalized evidence items` 英文标签换成中文，统计从上下堆叠改成三栏并排（103 条证据 / 101 有材料待核 / 1 条登记缺口）
- **页面标题去口号化**：首屏及四个视图的 h1 原是设计稿里的主张句（`我到底被进了没有？` / `未知必须被看见` / `每个徽记都要落到一行原始记录` / `可带走的验证边界`），作为提案表态成立、作为页面名没有信息量；改为直白页面名（`本机入侵自检` / `盲区` / `证据链` / `回执`），"五堵墙"保留但在副标题里点明它指哪五类攻击面。结论句 `不能说守住` 不动——那是"敢说出口的结论"，属于该保留的直白
- `buildHistoricalAnswerCard` 收敛为 `answercard.FromStore` 的薄封装，删掉 main.go 里那份重复投影逻辑
- 导航第一项由「问诊」改名「答复卡」；答复卡页新增动作条（导出 / 自检）与自检结果面板
- 「原有能力」面板重写为真实端点清单（不再指向不存在的 `/api/selftest`、`/api/report.md`）

---

## Go `0.2.0-go` — 2026-11-23

### 新增 · `atfieldd --serve`：从 CLI 骨架变成可常驻服务

`--serve` / `--addr` 把 api + webui（embed）+ enforcer + store + 采集轮询 + detect 串成一条链路：
每个采集器一条 goroutine、错峰 200ms 启动，事件入库 → 引擎 Observe → 告警入库 → 合并回写。

- 默认只监听回环；非回环必须 `--allow-remote` **且** `--token` 两把锁同时打开。
- 封禁只做 dry-run（构造命令、语法校验、不加载），`POST` 需 CSRF 头。
- SIGINT/SIGTERM 优雅退出：停采集 → 落盘（事件与告警各写 `jsonl`）。

### 新增 · 采集器全接线

`Registry` 三平台补齐 `session` / `integrity` / `baseline` / `logstream` / `authlog`，
顺序与 Python `REGISTRY` 逐项对齐（顺序影响控制台展示与对拍输出，改顺序等于改行为）。
实测 10 个采集器、单轮 125 事件；`--selftest` 9 个可用，`privileged` 诚实报
「需要 root 与 Full Disk Access」而不是静默少采。

### 修复 · `totals` 恒为 0

`process` / `network` / `persistence` 原先只返回可疑事件，全量条数被丢弃。
补 `Snapshot()` 后 `totals` 才有真实值（进程 903 / 连接 95 / 持久化 944 条中 10 条可疑）。
`persistence` 的 `known` 加了互斥锁——HTTP 协程会读它，Go 的 map 并发读写是 fatal。

### 实测 · Python ↔ Go 对拍

| 流 | 事件 | Python 告警 | Go 告警 | 对齐率 |
|---|---:|---:|---:|---:|
| Go 自采（3 轮） | 519 | 10 | 10 | 100% |
| Python 自采（3 轮） | 215 | 4 | 4 | 100% |
| Python 守护真实历史 | 46,599 | 1,715 | 1,715 | 100% |

逐字段比较 `severity / name / detail / advice / tags / mitre / reasons(顺序) / subject /
dedup_key / count / ts / first_ts / last_ts`。引擎侧零判定差异。

### 新增 · 覆盖诊断（`internal/parity/coverage.go`）

把「有事件量但两侧 0 告警」的盲区顶到台面上。首轮就抓到一条：
**Go 的进程采集器只发 `process.suspicious`，而规则只认 `process.start`** ——
`AEG-001~006 / 030 / 073` 八条规则在 Go 侧结构上不可达。这是采集器契约不符，不是引擎判定错，
所以口径是「写进报告 + 加测试禁止在规则里加 kind 别名掩盖」，而不是改规则凑数。

### 性能

| 指标 | Python | Go |
|---|---|---|
| 常驻内存 | 76.4 MB | **20.8 MB**（约 1/3.7） |
| 引擎跑 46,599 事件 | 3.30 s | **1.47 s**（2.2×） |
| 交付形态 | `.app` 8.2 MB（内嵌 7.2 MB Python runtime） | 单文件，无运行时依赖 |

冷启动 Go 略慢（6.5–7.3s vs 5.3–5.6s）：采集器串行，logstream 3.0s + fileless 1.6s + authlog 0.8s。

### 已知缺口（诚实清单）

- **关联器未迁**：`incidents` 恒为 0，Go 没有 correlator，也没有 ueba/ndr 衍生事件与融合告警。
- **路由 Go 23 条 / Python 80 条**：缺的 59 条含 users/auth/RBAC/月报/更新/AI/情报/诱饵/playbook 等面板。
- **认证只有令牌模式**：Python 的 `users.json` + scrypt + RBAC + 失败锁定未迁；
  因此默认是「开放模式且只允许回环」，401/403 响应形状与 Python 一致但登录流程不存在。
- **数据目录刻意分离**（`~/.atfield-go` vs `~/.atfield`）：两边 `events.jsonl` / `findings.jsonl`
  字段集不同，交替追加会让双方重放都读到半截记录。合并前必须先统一落盘 schema。
- `loginitem`（securitysw）采集器未迁。

---

## Python `v1.1.3` — 2026-11-19

### 新增 · 情报闸门（总纲 2.1）

CIDR 最长前缀匹配 + 保留网段前置 + 时效衰减；三处写死的等级改由闸门计算。
配套降噪三项（总纲 2.3 / 2.4）：去重键重构、hourly 直方图接入判定、抑制条件字段化。

### 新增 · 凭据静态暴露盘点 + 诱饵端口（总纲 2.5 / 2.6）

### 新增 · 控制台视觉层

接入 AR TEX 共享视觉层，默认深色毛玻璃；告警表展示聚合条数与首末样本。

### 新增 · 只读对拍适配器

`parity_cli.py`：与 Go 侧 `cmd/parity` 同口径逐条喂事件，支撑上面的 100% 对拍。
