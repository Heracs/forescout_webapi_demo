# Forescout API 技术指南与集成实践

**v1.4.0** · [English](api-guide.md) | 简体中文 · [快速启动](../README.zh-CN.md) · [操作手册](operation-manual.zh-CN.md)

## 先从客户的问题选择接口

| 客户问题 | 插件及认证 | 请求 | 可以验证什么 |
|---|---|---|---|
| 哪些设备运行 Windows？ | Web API 账号，JWT | `GET /api/hosts?os_classification=Windows` | 本次条件匹配的终端 |
| 哪些终端匹配某条规则？ | Web API，JWT | `GET /api/policies` 后调用 `GET /api/hosts?matchRuleId=…` | 指定策略或规则当前匹配的终端 |
| 告警 IP 对应哪台设备？ | Web API，JWT | `GET /api/hosts/ip/{ip}` | 设备身份及当前账号可见的属性 |
| NDR 如何向策略提供风险信号？ | DEX 账号，Basic | `POST /fsapi/niCore/Hosts` | 属性写入或清除的处理回执 |
| 设备联网前能否预登记？ | DEX 账号，Basic | `POST /fsapi/niCore/Lists` | 列表成员变更的处理回执 |
| IPAM 能否读取网络树？ | Admin API 专用账号，OAuth | `GET /adminapi/segments` | 已配置的网段结构，仅作研究说明 |

示例使用虚拟数据，省略无关字段。Demo 服务端通过 HTTPS 443 访问 Forescout，路径大小写需保持一致。两个新增查询均已在发布前通过实验环境实机验证。DEX 示例依据此前实验环境记录及本轮模拟回归。请按现场插件版本和权限复核。

### 先分清本机请求和产品请求

浏览器将 `os_classification=Windows` 这样的表单提交到本机 `POST /api/scenario/host-query/classification`。Demo 服务端登录 Forescout，再向产品发送对应的 GET。相同本机路径后缀换成 `/policies` 可读取目录，`/policy` 查询匹配终端。无后缀时用 `address` 查一台终端。若列表行同时提供 IP 和 MAC，浏览器还会提交 `expected_mac` 供本机核对身份。这些路由依赖当前演示环境，仅供本机界面使用。

```json
{"success":true,"message":"OK","data":{"hosts":[]},"api_calls":[{"method":"GET","path":"/api/hosts?os_classification=Windows","http_status":200,"outcome":"success"}]}
```

这段本机响应节选表示查询成功且当前无匹配。即使浏览器收到 HTTP 200，也应检查 `success` 和 `api_calls` 中每一步的回执。右栏展示发向产品的请求和过滤后的响应。复制列表结果只保留路径模板及计数。分享截图前仍需检查。

## Web API · 读取终端与策略

### 1. 登录并查看字段目录

```http
POST /api/login
Content-Type: application/x-www-form-urlencoded

username=<url-encoded-user>&password=<url-encoded-password>
```

实测返回 HTTP 200，正文为 JWT，以下用 `<JWT>` 代替。当前环境后续 GET 请求将令牌直接放入 `Authorization`，无 `Bearer` 前缀。Demo 每次操作单独登录。请勿将真实令牌复制到文档中。

```http
GET /api/hostfields
Accept: application/hal+json
Authorization: <JWT>
```

```json
{"hostFields":[{"name":"os_classification","type":"tree_path"},{"name":"fsapi_Demo_Risk_Level","label":"Demo Risk Level","type":"string"}]}
```

上例节选了 Forescout 返回的字段信息。Demo 的调用面板仅预览字段名（`name`），自动映射时还会用 `label` 和 `type` 筛选候选属性。下文所有 Web API GET 示例都沿用 `Accept: application/hal+json` 请求头。

确认存在 `hostFields` 数组。字段查询成功证明具有目录读取权限。终端、策略读取及 DEX 写入需分别验证。实验环境中 `label` 是显示名，`name` 是 Web API 内部名，`Demo_Risk_Level` 是 DEX Property Tag。仅凭显示名无法确定 Tag。

### 2. 从分类条件筛选终端

```http
GET /api/hosts?prim_classification=Computer&os_classification=Windows&vendor_classification=VMware
Authorization: <JWT>
```

```json
{"hosts":[{"hostId":42,"ip":"192.168.1.100","mac":"020000abcdef","ipv6":[]}]}
```

设备功能用 `prim_classification`，操作系统用 `os_classification`，厂商及型号用 `vendor_classification`。至少填一项。另一个字段 `vendor` 代表网卡厂商。输入关键词或分类路径，Demo 自动编码并略过空项。实测部分路径可以匹配，大小写影响结果，多项组合返回交集。不同现场应对照实际分类值验证。

HTTP 200 且返回 `{"hosts":[]}` 表示无匹配。缺失 `hosts` 或数组结构异常时显示错误。计数只代表本次返回的终端数。点击某行详情才会发起单台查询。

### 3. 从策略找到匹配终端

```http
GET /api/policies
Authorization: <JWT>
```

```json
{"policies":[{"name":"Managed devices","policyId":9007199254740993,"rules":[{"name":"Needs review","ruleId":-9007199254740995}]}]}
```

选择「全部规则」使用父策略 `policyId`。选择具体规则时使用对应的 `ruleId`。两种请求都用 `matchRuleId`，保留符号和全部数字。Demo 用 Python 整数解析回执，以十进制字符串传递选项，避免 JavaScript Number 改变 ID。

```http
GET /api/hosts?matchRuleId=-9007199254740995
Authorization: <JWT>
```

```json
{"hosts":[{"ip":"192.168.1.100","mac":"020000abcdef"}]}
```

对照父策略和子规则返回的终端列表，可了解当前匹配范围。此操作不会发起策略重检。是否已切换 VLAN 等处置结果需单独查看控制台及实际网络状态。

### 4. 查看单台终端或回读风险属性

```http
GET /api/hosts/ip/192.168.1.100
Authorization: <JWT>
```

```json
{"host":{"ip":"192.168.1.100","mac":"020000abcdef","fields":{"online":{"value":"true"},"fsapi_Demo_Risk_Level":{"value":"HIGH"}}}}
```

也可用 `GET /api/hosts/mac/020000abcdef`。只回读风险时可用 `GET /api/hosts/ip/192.168.1.100?fields=ip,mac,fsapi_Demo_Risk_Level`。先核对 `host` 身份，再查看 `fields`。字段可能含时间戳、列表或嵌套对象。缺少某个属性可能是尚未采集、权限不可见或尚未赋值。

## DEX · 向 Forescout 发送 XML

使用 DEX 的 **CounterACT Web Service** 配置。下列两条路径都使用 `Content-Type: application/xml` 和 `Authorization: Basic <base64>`。编码前为 `username@account:password`，其中 account 为 DEX Account Name。请使用 HTTPS 并保护编码后的内容。写入过程无需 Web API 的 JWT。

### Hosts · 上报风险信号

创建专用单值字符串属性，例如 **Demo Risk Level**，设置 Tag 为 `Demo_Risk_Level`，关联对应 DEX 账号。对已识别终端发送 `POST /fsapi/niCore/Hosts`，正文如下。

```xml
<FSAPI TYPE="request" API_VERSION="1.0">
  <TRANSACTION TYPE="update">
    <OPTIONS CREATE_NEW_HOST="false"/>
    <HOST_KEY NAME="ip" VALUE="192.168.1.100"/>
    <PROPERTIES>
      <PROPERTY NAME="Demo_Risk_Level"><VALUE>HIGH</VALUE></PROPERTY>
    </PROPERTIES>
  </TRANSACTION>
</FSAPI>
```

```xml
<FSAPI TYPE="response"><STATUS><CODE>FSAPI_OK</CODE>
  <MESSAGE>Successfully updated [1] properties for host [ip=192.168.1.100]</MESSAGE>
</STATUS></FSAPI>
```

核对 HTTP 200、XML 状态和回执中可用的处理数量。处理过的值可能与原值相同。通过 Web API 回读字段，再分别核对策略命中和实际处置。从 MAC 开始时，Demo 先定位 IPv4，写入前再次复核地址。

清除属性时向同一路径提交以下 XML。Demo 为每个映射的 Tag 单独发送删除请求，失败或结果不明确时停止。成功回执含 `FSAPI_OK` 及删除消息。清除范围包括本次上报未填写的已映射属性，无法恢复先前的值。

```xml
<FSAPI TYPE="request" API_VERSION="1.0">
  <TRANSACTION TYPE="delete">
    <HOST_KEY NAME="ip" VALUE="192.168.1.100"/>
    <PROPERTIES><PROPERTY NAME="Demo_Risk_Level"/></PROPERTIES>
  </TRANSACTION>
</FSAPI>
```

### Lists · 登记离线终端

用 `POST /fsapi/niCore/Lists` 操作预先配置的 Property List。以下示例登记一台设备。

```xml
<FSAPI TYPE="request" API_VERSION="2.0">
  <TRANSACTION TYPE="add_list_values">
    <LISTS><LIST NAME="Demo-Employee"><VALUE>020000abcdef</VALUE></LIST></LISTS>
  </TRANSACTION>
</FSAPI>
```

```xml
<FSAPI TYPE="response"><STATUS><CODE>FSAPI_OK</CODE>
  <MESSAGE>Successfully added values to the [1] lists.</MESSAGE>
</STATUS></FSAPI>
```

删除演示成员时将事务类型改为 `delete_list_values`，列表和值保持不变。核对 HTTP 200、`FSAPI_OK` 及回执是否与操作一致。重复添加也可能成功。单凭回执无法判断成员归属或网络准入情况。仅删除确认属于演示的成员。

**测试 DEX** 先发送含空 `<LISTS/>` 的 `add_list_values`。实测成功回执报告 0 个列表。这一步没有目标成员，无需预先创建自定义属性或列表。同一按钮随后以临时 MAC 检查四个专用列表，确认添加后才删除。测试值删除收到 HTTP 200 和 `FSAPI_OK` 即显示成功，除非回执与请求的操作、列表或 MAC 冲突。这些探测可能触发策略。缺失列表只影响对应的 MAC 场景。

## Admin API · 网络树研究

本节仅说明可行性。Demo 不提供 Admin 账号表单或网段操作。使用独立的 Admin API 身份。[Forescout Admin API 命令参考](https://docs.forescout.com/modules-plugins/core-extensions/admin-api-plugin/admin-api-plugin/command-reference-link.html)说明 OAuth 令牌和网段接口。客户端参数及更新间隔请按现场版本核对。

```text
POST /fsum/oauth2.0/token
grant_type=password, client_id=<client>, username=<user>, password=<password>
→ access_token=<redacted>

GET /adminapi/segments
GET /adminapi/segments/Lab
Authorization: Bearer <access_token>
```

```json
{"node":{"name":"Lab","nodes":[],"ranges":["192.168.1.100-192.168.1.110"]}}
```

读取整树或指定子树，沿 `node.nodes` 查看子节点，在 `ranges` 中查看地址范围。此前实机读取过两种范围，并通过 `PUT /adminapi/segments` 在已有空叶节点添加和移除地址范围，最终整树与原内容一致。更新应按替换指定子树处理，提交不完整可能丢失已有配置。未验证树节点的新建、删除或最短强制更新间隔。

## 遇到差异时

收到 401 或 403 时，核对该接口对应的账号、令牌和权限。HTTP 成功但 XML 业务状态异常时，检查事务和业务码。写请求超时后先确认目标状态，再决定是否重试。遇到版本差异时，结合[Forescout 文档中心](https://docs.forescout.com/)对应版本的 Web API 或 Data Exchange Plugin 配置指南，逐项对照现场请求、实际回执和回读结果。
