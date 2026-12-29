# Forescout Web API Demo 架构说明 v1.2

适用版本 **v1.2.0** · 开发者参考 · [操作手册](operation-manual-v1.2.md)

应用提供两条独立的业务路径。安全事件联动通过 DEX Hosts 更新终端属性，按需使用 Web API 定位终端及读取结果。MAC 预登记通过 DEX Lists 更新白名单，审批无需 Web API 或终端在线。实际处置和准入均由现场策略决定。

## 1. 运行结构

在项目根目录执行 `python3 -m fsc_web_demo`。应用使用 Python 标准库、SQLite 和浏览器原生脚本，无需前端构建。所有应用文件位于 `fsc_web_demo/`。

| 模块 | 职责 |
|---|---|
| `__init__.py`、`__main__.py`、`config.py` | 版本号、启动参数、路径、端口、固定列表与超时 |
| `server.py` | 用 `ThreadingHTTPServer` 处理本机请求，校验 Host、写请求来源及表单，分发路由并返回 HTML 或 JSON |
| `views.py`、`template.py` | 生成初始化、安全事件、申请、审批页面和可单独更新的申请行 |
| `static/app.css`、`static/app.js` | 响应式分栏、异步操作、调用详情、脱敏复制及历史查询 |
| `actions.py`、`mac.py` | 环境校验、连接测试、审批与清理流程、单播 MAC 校验及规范化 |
| `events.py`、`hosts.py` | 安全事件表单、映射与复核、DEX Hosts 预览、执行和回执判定 |
| `forescout.py`、`security.py` | 构造请求、解析回执、生成脱敏数据、处理凭据及 HTTPS 连接 |
| `storage.py` | 数据目录锁、建库、短事务、状态更新与日志 |

浏览器只与本机服务通信。非空表单使用 UTF-8 的 `application/x-www-form-urlencoded`，上限 64 KiB。外部调用结果包含 `success`、`message`、`data` 和按执行顺序排列的 `api_calls`。本机 HTTP 200 只说明收到了处理结果，还要检查业务结果和各步回执。

## 2. 配置与外部调用

`/setup` 管理多个环境。同一环境内，Web API 与 DEX 共用 Forescout 地址和证书信任设置，各用一组凭据，可单独配置和测试。保存及切换时更新目标环境版本。审批和安全事件请求通过 `X-Environment-Id` 和 `X-Environment-Version` 标识页面上下文，后端再核对活动环境、版本及相关申请归属，过期操作返回 HTTP 409。

| 浏览器操作 | 后端访问 Forescout 的路径 | 能确认的范围 |
|---|---|---|
| 测试 Web API | `POST /api/login` 获取 JWT，再 `GET /api/hostfields` | 分别验证登录和字段读取权限 |
| 测试 DEX | Basic 认证，`POST /fsapi/niCore/Lists`，XML 中使用空 `<LISTS />` | 无目标列表或成员，不验证具体列表或 Hosts 写权限 |
| 可选四列表检查 | 同一 Lists 接口，逐列表添加临时 MAC，收到明确的新增回执后再删除 | 分别记录添加和清理结果，操作可能触发策略 |
| 批准、撤销 | 同一 Lists 接口，分别使用 `add_list_values` 和 `delete_list_values` | 依据本次回执判定，不能据此推断成员归属或策略命中 |

测试未保存的表单不会覆盖现有配置。四列表检查要求已保存的 DEX 配置与本次测试匹配、显式勾选且认证成功。后端校验检查批次、环境版本和列表顺序，在发送前先记录临时值。清理未获确认时保留待核对项，人工确认只更新本地记录。

请求预览和发送共用构造函数，预览不解密凭据、不联网、不写申请。终端定位和回读集成在安全事件页面。独立的终端查询和策略重检页面仍为占位。

## 3. 安全事件联动

页面为 `/demo/security-event`。浏览器向本机 `/api/scenario/security-event/{操作}` 发送 POST。服务器从当前环境读取地址、证书、凭据和已保存的属性映射。

| 操作 | 执行过程 |
|---|---|
| `fields` | Web API 登录后取字段目录。仅将内部名唯一、符合 `fsapi_<Tag>` 规则且有可用显示名的字符串字段作为候选 |
| `mapping` | 在本地保存 1 至 3 个互异的 Tag，风险等级必填。递增环境版本，使过期页面无法沿用旧映射 |
| `locate`、`query` | 登录后按 MAC 或 IP 调用 `GET /api/hosts/{kind}/{address}`。定位请求 `fields=ip,mac`，回读额外请求映射的 `fsapi_<Tag>`。检查目标后才返回选定字段 |
| `preview-update`、`preview-clear` | 根据输入 IPv4 或已定位 IP 在本机生成 XML，预览与发送共用构造函数 |
| `update`、`clear` | 显式确认后，按 IP 发送 DEX Hosts 请求。MAC 模式先经 Web API 复核 MAC 和预览时的 IP。不匹配则停止 |

`POST /fsapi/niCore/Hosts` 使用 DEX Basic 认证和 `API_VERSION="1.0"`。终端键为 `HOST_KEY NAME="ip"`，属性名用 Tag。一次 `update` 提交所有已映射且非空的属性，并指定 `CREATE_NEW_HOST="false"`。清除使用逐项 `delete`，省略 `OPTIONS` 和 `VALUE`。一次确认可触发 1 至 3 个请求，每个请求有独立回执。

解析完整 XML 后核对 HTTP 状态、DEX 状态、动作及回执中可识别的目标和数量。数量缺失时提示未核实，内容矛盾时提示人工核对。逐项清除遇到失败或未知结果即停止，不回滚或自动重试。查询由用户发起，字段缺失无法证明属性已被清除。

映射保存、上报、清除与 MAC 审批共用进程内写锁。远端调用期间关闭 SQLite 连接。操作结果复用 `api_logs`，不另建事件表。页面只展示 API 返回的处理结果，不推断策略状态。

## 4. 审批路径与七种状态

申请页为 `/demo/mac-list/request`，审批页为 `/admin/mac-list/requests`。两者共用本机接口前缀 `/api/scenario/mac-list`。

1. **提交申请时**，浏览器向 `/submit` 发送 POST。后端校验环境、DEX 配置、固定列表和申请信息，将 MAC 规范化为 12 位小写十六进制，写入 `pending`。明确缺失的列表会阻止提交。
2. **批准或撤销时**，浏览器向 `/{id}/approve` 或 `/{id}/revoke` 发送空正文 POST。`actions.process_request` 尝试取得进程内写锁，忙时立即返回 409。第一个事务按原状态更新为 `processing`，保存 `current_action` 并提交。
3. **关闭数据库连接后**，后端按原申请固定的目标、列表和 MAC 发送一次 DEX 请求。解析完整 XML 后再截取展示内容。成功要求 HTTP 200、`FSAPI_OK` 且回执与动作相符。没有自动重发机制。
4. **写回结果时**，`actions._finish` 在第二个事务中核对原动作，一起提交申请状态和日志。环境变更、审批写入和单个列表检查共用进程内写锁，等待网络时不占用数据库事务。

| 操作 | 起始状态 | 成功 | 明确失败 | 明确未发送 | 结果无法确认 |
|---|---|---|---|---|---|
| 批准 | `pending` | `approved` | `api_failed` | `pending` | `unknown` |
| 撤销 | `approved` | `revoked` | `approved` | `approved` | `unknown` |

拒绝申请时调用 `POST /{id}/reject`，在一个本地事务中将 `pending` 改为 `rejected` 并记日志。若批准已取得处理权，拒绝无法覆盖 `processing`。

**结果未知时先核对原列表。** 浏览器未收到审批回执时只用 `GET /{id}/status` 查询本地进度。写回失败会尝试在本地记录 `unknown`。若仍失败，下次启动会将遗留的 `processing` 转为 `unknown`，保留原动作。SQLite 回滚无法撤回已经发出的外部操作。

人工核对后调用 `POST /{id}/confirm`，只修改本地状态。成员仍在时恢复为 `approved`，其中批准结果未知时还须确认该成员可由 Demo 管理。成员不在时，原批准记为 `api_failed`，原撤销记为 `revoked`。无法确认归属时保留 `unknown`。

## 5. SQLite 与历史记录

同一数据目录只允许一个实例。启动时取得操作系统文件锁，检查 `fsc_web_demo/data/demo.sqlite3` 的结构，新库一次建表并启用 WAL。每个连接开启外键检查。旧库结构不兼容时停止启动，不自动迁移或清空。

| 表 | 存储内容与约束 |
|---|---|
| `settings` | 当前环境 ID、全局详情保存开关和按 `event_mapping:<环境 ID>` 保存的 JSON 映射。删除环境或更换服务器时清除对应映射 |
| `environments` | 名称、地址、启用状态、版本、两套账号、证书指纹及最近测试摘要。有申请或待清理项时禁止删除或更换服务器 |
| `requests` | 所属环境、申请信息、原始及规范化 MAC、列表、状态和当前动作。部分唯一索引保证同一环境、列表和规范化 MAC 在 `pending`、`processing`、`approved`、`unknown` 中最多有一条记录 |
| `api_logs` | 环境、可空申请编号、动作、结果、摘要、可选详情和待清理标记。复合外键确保关联申请属于同一环境 |

历史先按环境取摘要，再按日志 ID 读取详情。默认只存摘要。开启详情后，复制与持久化共用二次脱敏逻辑，去除设备标识、Hosts 属性名和值，DEX 回执只保留状态码，字段目录只保留计数。详情满 7 天即不可见，在启动或访问历史时清除。待清理的合成 MAC 单独保留至核对完成。

## 6. 使用边界与回归

- 默认只监听本机 `127.0.0.1:8000`。`--ssl` 使用自备证书，默认端口 8443。管理页面无登录，密码仅做可逆混淆。请在可信本机运行并保护数据目录。
- 出站 HTTPS 固定使用 443，默认验证系统信任链和主机名。自签名证书须先无凭据获取并独立核对 SHA-256 指纹，固定后在实际连接上再次比对，变化时停止发送凭据。
- 在开发仓库根目录运行 `python3 tests/run_tests.py`。默认在临时副本执行离线测试并阻断外连，不读取业务库或实机配置。仅显式启用 `--live` 才从独立测试配置执行 Web API 登录、字段读取、可选已知 MAC 查询和 DEX 零目标认证。实机列表增删和终端风险属性写入、回读及清除需另行在专用演示环境验证。
