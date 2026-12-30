# Forescout Web API Demo 架构说明

**v1.5.0** · [English](architecture.md) · [快速启动](../README.zh-CN.md) · [API 技术指南](api-guide.zh-CN.md) · [操作手册](operation-manual.zh-CN.md)

浏览器只与本机 Python 服务通信，由该服务调用 Forescout。Web API 读取终端和策略，DEX 更新终端属性及列表成员，Admin API 读取网络树并管理演示节点及其地址范围。

## 请求流程

在项目根目录执行 `python3 -m fsc_web_demo`。应用使用 Python 标准库、SQLite 和浏览器原生脚本，无需构建。以下路径均相对于 `fsc_web_demo/`。

| 模块 | 职责 |
|---|---|
| `__main__.py`、`config.py`、`server.py` | 启动仅监听本机回环地址的 HTTP 服务，校验主机、请求来源及表单，分发本机路由。 |
| `views.py`、`template.py`、`static/app.js`、`static/app.css` | 生成页面、响应操作，分栏展示业务结果和实际调用过程。 |
| `i18n.py`、`locales/en.json`、`locales/zh-CN.json` | 按请求选择语言，向 Python 与 JavaScript 提供中英文词条。 |
| `actions.py`、`mac.py`、`storage.py` | 核对活动环境，管理登记与清理流程，校验 MAC 并保存本地状态。 |
| `host_query.py`、`events.py`、`hosts.py` | 处理只读终端查询、属性映射、事件预览和 DEX Hosts 操作。 |
| `segments.py` | 校验整批网段、核对预览，构造整树或叶节点变更并验证回读结果。 |
| `forescout.py`、`security.py` | 构造产品接口请求，处理认证与 HTTPS 连接，解析回执并生成脱敏副本。 |

本机服务接受 URL 编码的 UTF-8 表单，上限 64 KiB。JSON 结果包含 `success`、`message`、`data` 和按执行顺序排列的 `api_calls`。即使本机 HTTP 状态为 200，仍需检查业务结果和每一步回执。

## 网络网段管理

页面 `/demo/network-segments` 模拟 IPAM 客户端。每次操作先通过 `POST /fsum/oauth2.0/token` 认证，再用返回的 Bearer 令牌调用 Admin API。

| 本机 POST 路由 | 输入 | 认证后调用的 Forescout 接口 |
|---|---|---|
| `/api/setup/test-adminapi` | 初始化表单 | 读取整树，报告节点数及地址范围数 |
| `/api/scenario/network-segments` | 空表单 | `GET /adminapi/segments` |
| `/api/scenario/network-segments/preview` | `operation` 为 `create`、`add` 或 `delete` 时传多行 `value`，`remove` 无需传 `value` | 读取整树。增删网段还会调用 `GET /adminapi/segments/Demo-IPAM`。本机构造待发 PUT |
| `/api/scenario/network-segments/confirm` | 同上，另传预览返回的 `revision` | 重新读取并复核预览。通过后发送一次 `PUT /adminapi/segments`，再回读整树或叶节点 |

浏览器只提交操作、相关参数和活动环境请求头。服务端根据刚从 Forescout 读取的数据构造 PUT。

- **创建和清理**提交完整的 `*root` 网络树。全树没有同名节点时，`create` 在根下追加 `Demo-IPAM` 及首批网段。`remove` 连同剩余网段一起删除该节点。确认时复核整树，写入后回读整树核对。
- **批量增删**仅提交唯一的 `Demo-IPAM` 叶节点。`create` 和 `add` 每行接收一个 IPv4 CIDR。任一条格式无效、重复或与已知范围重叠，整批不写入。`delete` 每行接收一个选中的原始范围。增删后回读叶节点，核对描述和全部范围。空叶节点可省略 `nodes` 和 `ranges`。

当前进程用环境 ID、Forescout 服务器、Admin API 用户名和最近一次验证通过的节点摘要核对新建节点的归属。服务重启会清空记录。环境版本变化会使旧预览失效，只要上述信息仍一致，就可以重新预览并清理节点。

本机写锁无法阻止其他客户端在最后一次读取与 PUT 之间修改网络树，请避免并发编辑。Demo 不会自动重发写请求。

## 终端信息查询

页面 `/demo/host-query` 向下表中的本机路由提交请求。每次操作由后端先调用 `POST /api/login` 登录，再用返回的 JWT 发起一次 Web API 读取。

| 本机 POST 路由 | 输入 | Forescout GET 请求 |
|---|---|---|
| `/api/scenario/host-query` | `address` 为 IPv4 或 MAC 地址。列表中两者齐全时另传 `expected_mac` 供本机核对 | `/api/hosts/{kind}/{address}`，不限制字段 |
| `/api/scenario/host-query/classification` | 一至三个非空分类条件 | `/api/hosts`，筛选参数按 URL 编码 |
| `/api/scenario/host-query/policies` | 空表单 | `/api/policies` |
| `/api/scenario/host-query/policy` | 带符号的十进制 `matchRuleId` | `/api/hosts?matchRuleId={id}` |

- **分类查询**。后端只接受 `prim_classification`、`os_classification` 和 `vendor_classification`。保留输入大小写，多个条件按 AND 组合。条件全空时在登录前拦截。
- **策略查询**。首次打开策略标签时读取目录，在当前页面复用，手动刷新或更换环境后重新读取。选择“全部规则”使用父策略的 `policyId`，选择具体子规则使用对应的 `ruleId`。Python 把 ID 转成十进制字符串供选择控件使用，并生成格式化 JSON，避免 JavaScript 改写大整数。匹配结果仅反映查询时的选中情况，无法证明已执行处置。
- **结果列表**。两种查询都读取 `hosts[]`。空数组表示未匹配到终端，数组缺失或格式错误则提示失败。数量仅代表这次返回的记录。点击详情才查询单台终端，优先使用有效 IPv4，其次使用有效 MAC。没有可用地址的行无法打开详情。系统不批量补查。
- **单台详情**。后端核对返回的终端身份，移除凭据和服务链接。浏览器从同一份回执提取 `host.fields`。复制请求时隐藏查询值和地址，复制响应时仅保留路径与计数。屏幕上展示的详情仍可能包含终端标识。

## 现有操作

| 场景 | 调用方式与影响 |
|---|---|
| 系统初始化 | Web API 测试先登录，再读取 `/api/hostfields`。DEX 先用 Basic 认证发送零目标列表请求。认证成功后，测试按钮自动向四个演示列表添加临时 MAC，确认新增后再删除，可能触发策略。 |
| MAC 准入登记 | 登记和删除直接调用 `POST /fsapi/niCore/Lists`，终端无需在线。结果不确定时先核对原列表再决定是否重试。本地状态查询不访问 Forescout。 |
| 安全事件联动 | Web API 发现 `fsapi_<Tag>` 属性并回读终端值。预览在本机生成 XML。确认后 DEX 向 `POST /fsapi/niCore/Hosts` 发送一次更新请求，包含本次填写的全部属性值。清除时向同一接口逐项发送删除请求，每个映射属性一条。使用 MAC 时，写入前复核预览中的 IP。清除遇到失败或不确定回执即停止。 |

本版不修改策略、不触发策略重检。实际网络处置取决于现场策略。

## 语言、状态与安全边界

手动选择的语言保存在 `fsc_lang` Cookie 中。未手动指定时，仅浏览器首选语言为 `zh-CN` 或 `zh-Hans-CN` 时显示简体中文，其余默认英文。已打开的标签页通过 `X-Demo-Language` 指定本机 API 回执语言。切换语言会刷新页面，不重放操作。用户数据及历史摘要保留原文。

查询请求携带 `X-Environment-Id` 和 `X-Environment-Version`。服务端在远端调用前后核对活动环境及版本，过期时返回 HTTP 409。查询条件变化后，浏览器丢弃迟到的旧结果。

同一数据目录通过文件锁限制为单实例。SQLite 使用短事务，远端调用期间释放连接。`data/demo.sqlite3` 沿用 v1.4.0 的表结构。`settings` 保存活动环境、映射及各环境的 Admin API 账号和最近测试摘要。`environments` 保存服务器信息、Web API 和 DEX 账号及测试摘要。`requests` 保存登记记录，`api_logs` 保存操作摘要与待清理标记。服务端不持久化令牌、网络树、网段变更历史或查询响应正文。

请在可信的演示主机和网络中使用。本机页面无登录，密码仅做可逆混淆。HTTP 默认端口为 8000，使用 `--ssl` 时需自备证书和私钥，默认端口为 8443。出站 HTTPS 使用 443。已有固定证书的环境沿用原设置，其他环境先使用系统验证。遇到自签名叶证书时，在当前进程内按服务器首次信任，证书变化时停止发送凭据。Web API 和 Admin API 响应上限为 8 MiB，DEX 为 1 MiB。

服务先获取实例锁、绑定本地端口，启用 HTTPS 时还会加载本地证书和私钥，之后才转换旧库。程序原位使用已有数据库，检查非空 SQLite 预写日志（WAL）中已提交的变更。识别到受支持的三表库时，在事务内转换已保存的连接配置，并归档旧登记和调用日志。未知表结构会阻止启动。目录选择和备份详见[覆盖升级](operation-manual.zh-CN.md#覆盖升级)。

## 验证范围

开发仓库中运行 `python3 -IB tests/run_tests.py`，默认使用隔离临时副本及合成数据，阻止对外连接。可选的 `--live` 模式通过独立测试配置执行 Web API 登录、字段读取、可选的单台终端核对及 DEX 零目标认证。分类、策略查询及 Admin API 需另行验证。
