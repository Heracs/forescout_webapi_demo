# Forescout Web API Demo 架构说明

**v1.4.0** · [English](architecture.md) · [快速启动](../README.zh-CN.md) · [API 技术指南](api-guide.zh-CN.md) · [操作手册](operation-manual.zh-CN.md)

浏览器只与本机 Python 服务通信，由该服务调用 Forescout。本版新增分类查询和策略查询，两条路径都能打开原有的单台终端详情。整个查询过程只需要 Web API 账号，不改变 Forescout 数据。

## 请求流程

在项目根目录执行 `python3 -m fsc_web_demo`。应用使用 Python 标准库、SQLite 和浏览器原生脚本，无需构建。以下路径均相对于 `fsc_web_demo/`。

| 模块 | 职责 |
|---|---|
| `__main__.py`、`config.py`、`server.py` | 启动仅监听本机回环地址的 HTTP 服务，校验主机、请求来源及表单，分发本机路由。 |
| `views.py`、`template.py`、`static/app.js`、`static/app.css` | 生成页面、响应操作，分栏展示业务结果和实际调用过程。 |
| `i18n.py`、`locales/en.json`、`locales/zh-CN.json` | 按请求选择语言，向 Python 与 JavaScript 提供中英文词条。 |
| `actions.py`、`mac.py`、`storage.py` | 核对活动环境，管理登记与清理流程，校验 MAC 并保存本地状态。 |
| `host_query.py`、`events.py`、`hosts.py` | 处理只读终端查询、属性映射、事件预览和 DEX Hosts 操作。 |
| `forescout.py`、`security.py` | 构造产品接口请求，处理认证与 HTTPS 连接，解析回执并生成脱敏副本。 |

本机服务接受 URL 编码的 UTF-8 表单，上限 64 KiB。JSON 结果包含 `success`、`message`、`data` 和按执行顺序排列的 `api_calls`。即使本机 HTTP 状态为 200，仍需检查业务结果和每一步回执。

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

本版不修改策略、不触发策略重检，也不调用 Admin API。实际网络处置取决于现场策略。

## 语言、状态与安全边界

手动选择的语言保存在 `fsc_lang` Cookie 中。未手动指定时，仅浏览器首选语言为 `zh-CN` 或 `zh-Hans-CN` 时显示简体中文，其余默认英文。已打开的标签页通过 `X-Demo-Language` 指定本机 API 回执语言。切换语言会刷新页面，不重放操作。用户数据及历史摘要保留原文。

查询请求携带 `X-Environment-Id` 和 `X-Environment-Version`。服务端在远端调用前后核对活动环境及版本，过期时返回 HTTP 409。查询条件变化后，浏览器丢弃迟到的旧结果。

同一数据目录通过文件锁限制为单实例。SQLite 使用短事务，远端调用期间释放连接。沿用 `data/demo.sqlite3` 的四张表。表 `settings` 保存活动环境和映射，`environments` 保存连接信息及最近测试摘要，`requests` 保存登记记录，`api_logs` 保存操作摘要与待清理标记。终端查询和策略目录均不新增表，不保存查询历史或响应正文。

请在可信的演示主机和网络中使用。本机页面无登录，密码仅做可逆混淆。HTTP 默认端口为 8000，使用 `--ssl` 时需自备证书和私钥，默认端口为 8443。出站 HTTPS 使用 443。已有固定证书的环境沿用原设置，其他环境先使用系统验证。遇到自签名叶证书时，在当前进程内按服务器首次信任，证书变化时停止发送凭据。Web API 响应上限为 8 MiB，DEX 为 1 MiB。

## 验证范围

开发仓库中运行 `python3 -IB tests/run_tests.py`，默认使用隔离临时副本及合成数据，阻止对外连接。可选的 `--live` 模式通过独立测试配置执行 Web API 登录、字段读取、可选的单台终端核对及 DEX 零目标认证。分类和策略查询需另行验证。写入及异常恢复应使用模拟回执或明确授权的演示环境。
