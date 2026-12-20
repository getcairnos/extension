# AI浏览器助手（Cairn AI Assistant）浏览器扩展

Chromium 内核浏览器（Chrome / Edge）的 Manifest V3 扩展，配合局域网内的成蹊 AI 路由器使用，提供两项能力：

- **工具栏角标**：实时显示当前标签页的出口。
- **Popup**：把当前域名指定到某条出口线路或前置高速通道。

所有规则都写入路由器的“按域名多出口分流”（`ConfigState.DomainSlotRules`，管理页 `#domainSlotRulesCard`），每次修改都返回白盒回执，并可以撤回。

后端接口见 `internal/webui/ext_*.go`，契约来自 Issue #180；开放接口标准的后续步骤见 Issue #202。

## 唯一来源

- 本目录是AI浏览器助手扩展的**唯一来源**。路由器 AI 服务（ai-service）“下载扩展包”里打包的就是本目录的内容，不再有第二份扩展代码。
- 旧的 `browser-ai-assistant`（2.x）不再维护，不再接收修改；已装 2.x 的用户请改装本扩展。

## 安装（开发者模式）

1. 打开 `chrome://extensions`（Edge 为 `edge://extensions`），开启“开发者模式”。
2. 点“加载已解压的扩展程序”，选择本目录 `clients/browser-assistant/`。
3. 扩展 ID 固定为 `njekkogjoepclckgldbhpmfijgnaabab`。它由 `manifest.json` 里的公钥 `key` 决定，路由器的跨域白名单只放行这个来源。

## 配对

1. 在路由器管理页打开“设置 → 密码与升级 → 访问与安全 → 浏览器助手配对”，点“生成配对码”。配对码 60 秒内有效，只能用一次。
2. 点击工具栏图标，填写路由器地址和配对码，点“确认配对”。
3. 浏览器会询问是否允许访问该路由器地址。允许后，扩展用配对码换取访问凭证。
   - 凭证只保存在 `chrome.storage.local`，只通过请求头 `X-Ext-Token` 发送。
   - 路由器只保存凭证的摘要，凭证只在配对时的局域网 IP 上有效。
4. 吊销：在同一张卡片的列表中点“吊销”，扩展立即失效。扩展里的“解除本机配对”只清除本地凭证。

## 角标

| 角标 | 含义 | 底色 |
| --- | --- | --- |
| `US` / `JP` …（出口国家代码，没有国家代码时取线路名缩写） | 经出口线路 | 青蓝 |
| `速` | 前置高速通道 | 紫 |
| `直` | 本地直连 | 绿 |
| `停` / `!` | 已拦截、路由器暂停，或出口防漂移熔断 | 红 |
| `?` | 本机尚未配置线路 | 灰 |
| 无 | 浏览器内部页、本地文件、局域网地址，或尚未配对 | — |

同一域名的查询结果缓存 30 秒（`chrome.storage.session`），并发的相同请求会合并成一次。

## 权限

| 权限 | 用途 |
| --- | --- |
| `storage` | 保存配对信息与短期查询缓存 |
| `tabs` | 读取当前标签页的网址，以便按域名查询出口 |
| 可选主机权限 | 配对时只申请所填路由器地址这一个来源，不申请全站访问 |

安装时不请求任何网站权限：manifest 没有 `host_permissions`，只有 `optional_host_permissions`。扩展没有内容脚本、没有侧边栏，不读取网页内容。后续只读浏览工具（Issue #202 PR-C）需要 `scripting` 时再加，并按站点单独申请主机权限。

## 本机 AI 用量（今天）

Popup 顶部的“本机 AI 用量（今天）”卡片显示本机今天经路由器 AI 服务发出的调用：花费（人民币和美元）、请求数、提示词缓存命中率、缓存省下的钱，并注明“来源：路由器账本 · 更新于 HH:MM”。

- 数据来自主程序 `GET /api/ext/ai-usage`（`X-Ext-Token` 鉴权）。主程序经回环地址读 ai-service 账本，只取扩展凭证绑定的那台设备（配对时的局域网 IP），不返回其它设备、全局预算、上游 Key 或余额。
- 提示词缓存命中率按 token 计算：`cache_read / (cache_read + cache_write + input_uncached)`。
- 路由器未装 AI 服务、AI 服务没启动或本机今天没有调用时，卡片显示原因，不显示 0。
- 放在 Popup 而不是侧边栏：每次点图标都会拉一次最新数字，不需要后台轮询，也不占侧边栏的对话空间。
- “在路由器上查看明细”打开路由器管理页的 AI 服务页面。全部设备的用量只有管理员能在管理页看。

## 安装包预填路由器地址

从路由器 AI 服务下载的扩展包可能带一个 `default-config.json`。扩展只读其中的 `routerUrl`，用来预填配对页（Popup 和侧边栏）的路由器地址，仍然需要在路由器上批准或输入配对码。

- 不读取、不保存任何令牌：文件里即使出现令牌或 Key 类字段也会被忽略。
- 没有这个文件，或文件内容无效时，行为与以前相同。
- 之前配对过的路由器地址优先于 `default-config.json`。

## 常驻模式（Issue #403）

给 24 小时开机的电脑用：路由器派只读查询，这台电脑在后台标签页打开官方后台页面、读出数字交回路由器。

- 入口：扩展“选项”页（popup 底部“常驻模式设置”）。开关默认关；打开后才向 `/api/ext/bus/register` 登记 `resident.read_template`，工具定义里带 `authorized_templates`。
- 模板白名单写死在 `src/lib/resident-templates.js`，路由器只能传 `template_id`；每个模板要在选项页单独点“允许”，同时申请该站点的可选主机权限，撤销时一并移除（另一个已允许模板还用到的站点权限保留）。
- 执行：开不激活的标签页，等页面加载出来；模板写了查看步骤的，就按步骤点查看类控件（如时间范围“今天”），每点一下都核对页面变成预期的样子；再确认页面显示的范围和筛选条件对，只读 `document.body.innerText` 按模板正则取数。最长 60 秒，结束一定关标签页；服务进程中途被回收时，下次启动会关掉残留的标签页。
- 只看不改（阿城 12-18 特批）：点击步骤只能写死在模板里，路由器只能传模板 id；另有禁点词兜底（充值、购买、删除、创建、编辑、保存、提交、确定、导出、设置、登出等），链接和提交按钮也不点；不输入文字，不读 Cookie、localStorage 和密码。
- 执行期间每 20 秒保活一次：调 `POST /api/ext/bus/heartbeat`（`client_id` 为登记时的那个）刷新主程序的 LastSeen，同时让 MV3 后台进程不被回收；主程序还没有这条路由（回 404）时，改用同样的工具表重新登记来刷新 LastSeen，不影响正在执行的任务；保活出错一律忽略，执行结束（成功、出错、超时）都会清掉定时器。
- 点击后不靠固定等待：标了 `data` 的步骤（如 DeepSeek 的“今天”）点完后，要同时满足四条才读数：出现预期文字；页面上没有加载态（`aria-busy`、`progressbar`、骨架屏和加载类名）；DOM 已静默 600 毫秒；数字比点击前有变化，或者模板登记的数据接口（DeepSeek 为 `/api/v0/usage/`）在点击后发出并完成了请求。轮询、埋点、心跳等其他路径的请求不算；没登记接口的模板只能靠数字变化。页面一打开就已经是目标视图的，不要求变化。8 秒内确认不了，回 `not_refreshed`（数据可能未刷新），不回数字。读数前还要求相隔 1 秒的两次读取一致。
- 结果里带 `steps`：每一步的目标（脱敏后截到 60 字以内）、结果（`ok` / `skipped` / `not_found` / `refused` / `not_refreshed` / `page_changed`），数据步骤另带 `settle`（数字是否变化、数据请求数、用时）。
- 碰到登录页、人机验证或白名单外网址，回 `need_login` / `need_human` / `page_changed`，不重试、不自动登录。回传的 `raw`、`note` 各限 200 字。
- 本机只记最近一次任务的模板、状态和时间（popup、侧边栏显示“常驻模式已开 · 最近一次任务”），读数只交给路由器。

| 模板 id | 页面 | 读数 | 点击 |
| --- | --- | --- | --- |
| `deepseek_usage_today` | DeepSeek 开放平台用量页 | 今日消费、请求次数、Tokens，累计消费 | 清除筛选条件 → 时间维度 → 今天 |
| `anthropic_console_cost` | Claude 控制台费用页（`?range=mtd`） | 本月至今总费用、Token 费用 | 无 |
| `anthropic_console_credits` | Claude 控制台账单页 | 额度余额、购买额度、可用促销抵扣金 | 无 |
| `google_one_ai_credits` | Google One AI 点数活动记录 | AI 点数余额 | 无 |
| `google_aistudio_spend` | Google AI Studio 支出页 | 本月支出、近 28 天费用/节省/净费用 | 无 |

### 交互查看（Issue #415）

`resident.inspect_site`：在已授权站点内，按封闭动作只读查看官方后台页面。和模板共用同一个执行引擎（`src/lib/resident-engine.js`：后台标签页、Origin 与登录守卫、加载判定、一定关页）。

- **授权**：在同一个选项页，按站点点“允许交互查看”（申请该站点的可选权限，默认都不允许，随时可撤销）。总开关仍然是“常驻模式”。至少允许一个站点时，才登记 `resident.inspect_site`，工具定义里带 `authorized_sites`。
- **站点档案**（`src/lib/resident-templates.js` 的 `RESIDENT_SITES`）：写死 Origin、可读路径前缀、禁区前缀、登录路径与登录站点、数据接口路径。新增站点只能靠扩展发版。

| 站点 | 可读路径 | 禁区（节选） | 数据接口 |
| --- | --- | --- | --- |
| DeepSeek 开放平台 | `/usage`、`/transactions` | `/api_keys`、`/top_up`、`/settings` | `/api/v0/usage/` |
| Claude 控制台 | `/spending`、`/usage` | `/settings`、`/api-keys`、`/spending/limits` | 无 |
| Google One | `/ai` | `/settings`、`/plans`、`/payment` | 无 |
| Google AI Studio | `/spend`、`/usage`、`/rate-limit` | `/api-keys`、`/billing`、`/settings` | 无 |

- **入参**：`origin`、`start_path`、`actions`（另可带 `run_id`）。和主程序 #417 的 `parseResidentInspectArgs` 用同一套校验，未知字段或超限都会整单拒绝（`bad_request`）。
  - 动作只有 5 种：`navigate {path}`、`click {target}`、`select {target}`、`wait {for: {text|gone}, max_ms ≤ 10000}`、`read {region: {heading|selector}, max_chars ≤ 4000}`。
  - 限额：每次最多 8 步、3 个页面（含起始页）、2 次 `read`、60 秒。
  - `target` 用 `role`+`name`（`match` 为 `exact` 或 `prefix`）、`text` 或受限 CSS `selector` 定位，可加 `near_heading` 限定区块。必须恰好命中 1 个可见元素，0 个回 `not_found`，多个回 `ambiguous`。
- **只读守卫**（`src/lib/resident-page.js`，注入到页面的隔离环境）：默认拒绝。
  - 先查属性和语义：禁用、可编辑、submit/reset、表单内按钮、开关类、下载、新窗口、跨域链接、写操作路径链接、禁区或可读范围外的链接。
  - 再查文字：可见文字、`aria-label`、`title`、`data-testid` 合并后过危险词表（模板的禁点词，加上限额、密钥、邀请、secret、limit、新建或删除 key 等）。
  - 只放行 tab、option、成组的 radio、带 `aria-expanded`/`aria-haspopup` 的展开或下拉、`summary`、分页、日期与筛选控件、弹层里的选项，以及可读范围内的同站链接。
  - 拒绝时给原因码，如 `danger_text`、`in_form`、`write_href`、`not_view_control`。
  - 不输入文字、不提交表单；唯一改值的是不在表单里的原生 `<select>` 选项。
- **刷新确认**：每次点击或选择后，要求没有加载态、DOM 静默 600 毫秒，并且页面文字有变化或站点档案登记的数据接口在点击后有请求完成。8 秒内确认不了就回 `not_refreshed`，不回页面文字。
- **回传**：`status`（模板的 7 种之外另有 `not_refreshed`、`refused`、`bad_request`）、`origin`、`final_path`、`read_at`、`steps`、`content_trust: "untrusted_page_text"`、`note`。
  - `steps` 每步带 `op`、`target`（脱敏后截到 60 字以内）、`result`（`ok` / `refused` / `not_found` / `ambiguous` / `not_refreshed` / `skipped`）、`reason`、`settle`。
  - 只有成功时才带 `page`：`title`、`headings`（≤ 20）、`text`（≤ 4000 字）、`truncated`、`redactions`。页面里标了 `data-sensitive` 或卡号自动填充的区块整块隐藏；回传前去掉 API Key、Bearer 令牌、卡号（Luhn）、手机号、邮箱用户名。主程序会再脱敏一次，并按不可信数据交给 AI。

## 作用范围

- AI浏览器助手只能修改**本机**的规则（`scope=device`）。
- 作用于全部纳管设备的规则只能由管理员在管理页修改。
- 撤回只能撤回本扩展自己做的修改，并且只还原“按域名多出口分流”规则。

## 测试

```sh
cd clients/browser-assistant && npm test
```

覆盖的内容：
- 固定扩展 ID、显示名与最小权限（安装时无网站权限、无内容脚本、无侧边栏）。
- 扩展内不出现第三方 AI 网站域名，也不调用已删除的旧接口。
- 网址筛选。
- 路由器地址解析。
- 管理页跳转深链。
- 角标映射。
- 本机 AI 用量卡片的文案与状态（无数据时显示原因而不是 0），以及 `default-config.json` 只取路由器地址、忽略令牌。
- 常驻模式：未授权拒绝、白名单外网址拒绝、登录页与人机验证识别、解析正确、标签页一定会关、回传长度上限（`tests/resident.test.mjs`）。
- 交互查看：参数校验与主程序一致、站点档案与路径边界、只读守卫逐条拒绝与放行（用 DeepSeek 用量页的真实控件结构做夹具）、定位恰好 1 个、刷新确认只认登记接口、脱敏与限长、未授权不开页、一定关页（`tests/resident-inspect.test.mjs`）。
