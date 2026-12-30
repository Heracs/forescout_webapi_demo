# Forescout Web API Demo 架构说明 v1.3.0

适用版本 **v1.3.0** · 开发者参考 · [操作手册](operation-manual-v1.3.0-release.md)

应用提供三条独立的业务路径。终端信息查询通过 Web API 只读获取单台设备的属性。安全事件联动通过 DEX Hosts 更新终端属性，按需使用 Web API 定位终端及读取结果。MAC 预登记通过 DEX Lists 更新白名单，登记无需 Web API 或终端在线。实际处置和准入均由现场策略决定。

## 1. 运行结构

在项目根目录执行 `python3 -m fsc_web_demo`。应用使用 Python 标准库、SQLite 和浏览器原生脚本，无需前端构建。所有应用文件位于 `fsc_web_demo/`。

| 模块 | 职责 |
|---|---|
| `__init__.py`、`__main__.py`、`config.py` | 版本号、启动参数、路径、端口、固定列表与超时 |
| `server.py` | 用 `ThreadingHTTPServer` 处理本机请求，校验 Host、写请求来源及表单，分发路由并返回 HTML 或 JSON |
| `views.py`、`template.py` | 生成初始化、终端信息查询、安全事件、终端登记、登记管理页面和可单独更新的登记行 |
| `static/app.css`、`static/app.js` | 响应式分栏、异步操作、当次调用、脱敏复制及操作回执 |
| `actions.py`、`mac.py` | 环境校验、连接测试、登记与清理流程、单播 MAC 校验及规范化 |
| `host_query.py` | 单终端地址校验、完整属性读取、身份核对与响应脱敏 |
| `events.py`、`hosts.py` | 安全事件表单、映射与复核、DEX Hosts 预览、执行和回执判定 |
| `forescout.py`、`security.py` | 构造请求、解析回执、生成脱敏数据、处理凭据及 HTTPS 连接 |
| `storage.py` | 数据目录锁、建库、短事务、状态更新与日志 |

浏览器只与本机服务通信。非空表单使用 UTF-8 的 `application/x-www-form-urlencoded`，上限 64 KiB。外部调用结果包含 `success`、`message`、`data` 和按执行顺序排列的 `api_calls`。本机 HTTP 200 只说明收到了处理结果，还要检查业务结果和各步回执。

## 2. 配置与外部调用

`/setup` 管理多个环境。同一环境内，Web API 与 DEX 共用 Forescout 地址和证书信任设置，各用一组凭据，可单独配置和测试。保存及切换时更新目标环境版本。登记管理、安全事件和终端查询请求通过 `X-Environment-Id` 和 `X-Environment-Version` 标识页面上下文，后端再核对活动环境、版本及相关登记归属，过期操作返回 HTTP 409。

| 浏览器操作 | 后端访问 Forescout 的路径 | 能确认的范围 |
|---|---|---|
| 测试 Web API | `POST /api/login` 获取 JWT，再 `GET /api/hostfields` | 分别验证登录和字段读取权限 |
| 测试 DEX 第一步 | Basic 认证，`POST /fsapi/niCore/Lists`，XML 中使用空 `<LISTS />` | 无目标列表或成员，不验证具体列表或 Hosts 写权限 |
| 认证后自动检查四列表 | 同一 Lists 接口，逐列表添加临时 MAC，收到明确的新增回执后再删除 | 测试值删除收到 HTTP 200 和 `FSAPI_OK` 即成功，无需匹配英文提示或数量。操作可能触发策略 |
| 登记、删除 | 同一 Lists 接口，分别使用 `add_list_values` 和 `delete_list_values` | 依据本次回执判定，不能据此推断成员归属或策略命中 |

一次 DEX 测试使用当前表单连接参数。认证通过后依次检查四个列表。前端从同一响应中读取认证结论与逐项结果。检查失败只影响对应的 MAC 演示提示。已保存的环境在添加前登记临时值，保留清理未确认的项目。未保存的配置只在本次响应中返回核对信息。

请求预览和发送共用构造函数，预览不解密凭据、不联网、不写登记。终端定位和回读集成在安全事件页面。

## 3. 安全事件联动

页面为 `/demo/security-event`。浏览器向本机 `/api/scenario/security-event/{操作}` 发送 POST。服务器从当前环境读取地址、证书、凭据和已保存的属性映射。

| 操作 | 执行过程 |
|---|---|
| `fields` | Web API 登录后取字段目录。仅将内部名唯一、符合 `fsapi_<Tag>` 规则且有可用显示名的字符串字段作为候选。当前环境尚无映射且页面请求自动匹配时，三个标准 Tag 全部匹配才保存。保存前复核环境版本。部分匹配或仅显示名匹配只预填 |
| `mapping` | 在本地保存 1 至 3 个互异的 Tag，风险等级必填。递增环境版本，使过期页面无法沿用旧映射 |
| `locate`、`query` | 登录后按 MAC 或 IP 调用 `GET /api/hosts/{kind}/{address}`。定位请求 `fields=ip,mac`，回读额外请求映射的 `fsapi_<Tag>`。检查目标后才返回选定字段 |
| `preview-update`、`preview-clear` | 根据输入 IPv4 或已定位 IP 在本机生成 XML，预览与发送共用构造函数 |
| `update`、`clear` | 显式确认后，按 IP 发送 DEX Hosts 请求。MAC 模式先经 Web API 复核 MAC 和预览时的 IP。不匹配则停止 |

`POST /fsapi/niCore/Hosts` 使用 DEX Basic 认证和 `API_VERSION="1.0"`。终端键为 `HOST_KEY NAME="ip"`，属性名用 Tag。一次 `update` 提交所有已映射且非空的属性，并指定 `CREATE_NEW_HOST="false"`。清除使用逐项 `delete`，省略 `OPTIONS` 和 `VALUE`。一次确认可触发 1 至 3 个请求，每个请求有独立回执。

解析完整 XML 后核对 HTTP 状态、DEX 状态、动作及回执中可识别的目标和数量。数量缺失时提示未核实，内容矛盾时提示人工核对。逐项清除遇到失败或未知结果即停止，不回滚或自动重试。查询由用户发起，字段缺失无法证明属性已被清除。

映射保存、上报、清除与 MAC 登记共用进程内写锁。远端调用期间关闭 SQLite 连接。不存储事件或调用正文。页面只展示 API 返回的处理结果，不推断策略状态。

## 4. 终端登记与删除

本机接口前缀为 `/api/scenario/mac-list`。两种写操作均使用当前环境的 DEX 账号，调用 `POST /fsapi/niCore/Lists`，不调用 Web API。

- **登记**　`POST /register` 核对环境、规范化 MAC、检查固定列表并填入可选字段的默认值。取得处理权后直接发出一次 `add_list_values`。同一环境和列表下已登记、处理中或结果未知的 MAC 不重复提交。
- **删除**　`POST /{id}/revoke` 按登记记录取原始列表与规范化 MAC，发出一次 `delete_list_values`。成功后记录从管理页移除，明确失败时保留登记。
- **结果核对**　等待远端回执时不持有数据库事务。回执丢失或操作中断时先核对原列表，避免重发。`GET /{id}/status` 读取本地状态，`POST /{id}/confirm` 仅记录核对结果。

沿用旧库状态值，`approved` 对应已登记，`revoked` 对应已删除。旧版尚未执行的记录不会自动发送。旧页面的 `/submit` 路由已移除，升级后需刷新页面再登记。管理页面只列出已登记、处理中和结果未知的终端。卡片按可用宽度排列字段，状态与删除按钮保持对齐。

## 5. 终端信息查询

`/demo/host-query` 与旧入口 `/scenario/host-query` 展示同一页面。浏览器向本机 `POST /api/scenario/host-query` 提交单一 `address`。服务端复核当前环境、识别 IPv4 或规范化 MAC，使用该环境的 Web API 凭据登录并发出一次 `GET /api/hosts/{kind}/{address}`。不传 `fields`。MAC 查询只要求返回的 MAC 匹配，允许没有 IPv4 的设备。网络请求期间释放数据库连接，完成后再核对环境版本。

Web API 读取上限为 8 MiB。合法结果的最后一条调用记录包含脱敏 JSON，移除服务链接及凭据类信息。浏览器从同一份 JSON 提取 `host.fields`，兼容单值、复合值和元素带有 `timestamp`、`value` 的数组。接入端口和 VLAN 优先读取 `sw_port_desc`、`sw_port_vlan`，兼容 `sw_port`、`vlan`。在线状态来自 `online`，风险属性来自当前映射或默认的三个 Demo Tag。仅在展开时构建明细，属性筛选完全在浏览器中执行。复制请求时隐藏地址，复制响应时仅提供脱敏路径和属性总数。不写业务表或查询历史。

## 6. SQLite 与历史记录

同一数据目录只允许一个实例。启动时取得操作系统文件锁，检查 `fsc_web_demo/data/demo.sqlite3` 的结构，新库一次建表并启用 WAL。每个连接开启外键检查。旧库结构不兼容时停止启动，不自动迁移或清空。

| 表 | 存储内容与约束 |
|---|---|
| `settings` | 当前环境 ID、按 `event_mapping:<环境 ID>` 保存的 JSON 映射。删除环境、更换服务器或变更 DEX Account Name 时清除对应映射 |
| `environments` | 名称、地址、启用状态、版本、两套账号、证书指纹及最近测试摘要。有登记或待清理项时禁止删除或更换服务器 |
| `requests` | 所属环境、登记信息、原始及规范化 MAC、列表、状态和当前动作。部分唯一索引保证同一环境、列表和规范化 MAC 在 `pending`、`processing`、`approved`、`unknown` 中最多有一条记录 |
| `api_logs` | 环境、可空登记编号、动作、结果、摘要、待清理标记。复合外键确保关联登记属于同一环境 |

仅保留环境最近测试摘要、登记状态、操作摘要和待清理信息。页面按需展示及脱敏复制当次请求和响应，不写入调用正文。

## 7. 使用边界与回归

- 默认只监听本机 `127.0.0.1:8000`。`--ssl` 使用自备证书，默认端口 8443。管理页面无登录，密码仅做可逆混淆。请在可信本机运行并保护数据目录。
- 出站 HTTPS 使用 443。保留原环境已固定的证书。其他连接优先使用系统验证，仅遇自签名叶证书错误时自动首次信任，在进程内按服务器比对，证书变化时停止发送凭据。只在可信测试网使用。
- 在开发仓库根目录运行 `python3 tests/run_tests.py`。默认在临时副本执行离线测试并阻断外连，不读取业务库或实机配置。仅显式启用 `--live` 才从独立测试配置执行 Web API 登录、字段读取、可选的完整终端查询（先按 MAC，再按返回的 IPv4 核对同一终端）和 DEX 零目标认证。实机列表增删和终端风险属性写入、回读及清除需另行在专用演示环境验证。
