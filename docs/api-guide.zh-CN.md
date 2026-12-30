# Forescout API 技术指南与集成实践

**v1.5.0** · [English](api-guide.md) | 简体中文 · [快速启动](../README.zh-CN.md) · [操作手册](operation-manual.zh-CN.md)

## 先从客户的问题选择接口

| 客户问题 | 插件及认证 | 请求 | 可以验证什么 |
|---|---|---|---|
| 哪些设备运行 Windows？ | Web API 账号，JWT | `GET /api/hosts?os_classification=Windows` | 本次条件匹配的终端 |
| 哪些终端匹配某条规则？ | Web API，JWT | `GET /api/policies` 后调用 `GET /api/hosts?matchRuleId=…` | 指定策略或规则当前匹配的终端 |
| 告警 IP 对应哪台设备？ | Web API，JWT | `GET /api/hosts/ip/{ip}` | 设备身份及当前账号可见的属性 |
| NDR 如何向策略提供风险信号？ | DEX 账号，Basic | `POST /fsapi/niCore/Hosts` | 属性写入或清除的处理回执 |
| 设备联网前能否预登记？ | DEX 账号，Basic | `POST /fsapi/niCore/Lists` | 列表成员变更的处理回执 |
| IPAM 如何分配或回收网段？ | Admin API 专用账号，OAuth | `GET` 和 `PUT /adminapi/segments` | 增删节点后回读整树，增删范围后回读演示叶节点 |

示例使用虚拟数据，省略无关字段。Demo 服务端通过 HTTPS 443 访问 Forescout，路径大小写需保持一致。实测结论对应特定实验环境，请按现场插件版本和权限复核。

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

## Admin API · 网段分配与回收

使用独立的 Admin API 账号。以下 OAuth 客户端 ID 已在实验环境验证，请核对现场配置。

```http
POST /fsum/oauth2.0/token
Content-Type: application/x-www-form-urlencoded

grant_type=password&client_id=fs-oauth-client&username=<url-encoded-user>&password=<url-encoded-password>
```

后续网段请求使用返回的 `access_token`，加上 `Bearer` 前缀。「测试 Admin API」及「刷新网络树」通过 `GET /adminapi/segments` 读取整树。GET 回执将网络树放在 `node` 中。PUT 直接提交网段对象，去掉 `node` 外层和响应元数据。顶层的 `name` 决定更新范围。参见 [Admin API 命令参考](https://docs.forescout.com/modules-plugins/core-extensions/admin-api-plugin/admin-api-plugin/command-reference-link.html)。

| 操作 | `PUT /adminapi/segments` 顶层的 `name` | 提交和核对的内容 |
|---|---|---|
| 创建或清理演示节点 | `*root` | 提交当前完整网络树。在根节点的 `nodes` 中加入带首批网段的 `Demo-IPAM`，或移除本次创建的节点及剩余范围。回读整树核对 |
| 批量分配或回收网段 | `Demo-IPAM` | 提交完整叶节点，在 `ranges` 中追加一批网段或移除勾选的范围。回读核对描述和全部范围 |

**提交根节点时，遗漏的节点可能被删除。** Demo 在预览时读取整树，确认时重新读取。若整树发生变化，节点操作会中止。请避免其他客户端同时修改网络树。参见 [Forescout 网络树更新说明](https://docs.forescout.com/modules-plugins/core-extensions/admin-api-plugin/admin-api-plugin/important-information-about-updating-the-segments-tree-with-put-segments.htm)。

若要建节点时同时添加两个网段，将下面的对象追加到刚读到的根节点 `nodes` 数组。Demo 用一次 PUT 提交更新后的完整网络树。下方只展示新增的子节点。

```json
{"name":"Demo-IPAM","nodes":[],"ranges":["10.0.0.0/26","10.0.0.64/26"]}
```

实测中，读取整树和指定子树时，空叶节点都只返回 `{"name":"Demo-IPAM"}`，空数组 `nodes` 和 `ranges` 可能被省略。增删地址范围前，还要按名称读取演示叶节点。

```http
GET /adminapi/segments/Demo-IPAM
Authorization: Bearer <access_token>
Accept: application/json
```

```json
{"node":{"name":"Demo-IPAM","description":"Office","nodes":[],"ranges":["192.168.1.100-192.168.1.110"]}}
```

下例用一次 PUT 向已有演示节点追加两个未占用的网段，保留原地址范围和描述。

```http
PUT /adminapi/segments
Authorization: Bearer <access_token>
Content-Type: application/json

{"name":"Demo-IPAM","description":"Office","nodes":[],"ranges":["192.168.1.100-192.168.1.110","10.0.0.0/26","10.0.0.64/26"]}
```

预览时不发送 PUT。如果新增网段因匹配敏感值而无法完整回读，Demo 会在写入前提示并阻止整批提交。仅与服务器 IP 前缀相同不会触发脱敏。

确认后先复核目标再写入。PUT 返回 HTTP 200 后，若响应含 `warnings` 数组，页面展示告警数量，最终以随后的 GET 回读为准。

此前实机测试中，提交 `10.0.0.0/24` 后，GET 返回 `10.0.0.0-10.0.0.255`。两种写法表示同一个地址范围。Demo 按首尾地址核对，回收时从最新的 `ranges` 中移除回读到的那一项。

[原厂文档中的默认间隔](https://docs.forescout.com/modules-plugins/core-extensions/admin-api-plugin/admin-api-plugin/change-admin-api-command-request-rate-limits.htm)为网段读取 1 秒、更新 300 秒，现场配置可能不同。

**RC3 实机结果**　测试前已有一个空的 `Demo-IPAM`。前两次 PUT 各添加两个 /27 子网。第三次 PUT 从两批中各回收一个子网，随后 GET 只返回未勾选的两个范围。第四次 PUT 回收剩余两条，连续两次独立读取确认整树恢复到初始状态，原有空节点完整保留。创建节点并添加首批网段、连同剩余范围清理节点这两步已在隔离模拟环境验证。

**正式版验证范围**　本轮仅使用模拟 Admin API 响应，正式版实机验证待补测。

## 遇到差异时

收到 401 或 403 时，核对该接口对应的账号、令牌和权限。HTTP 成功但 XML 业务状态异常时，检查事务和业务码。写请求超时后先确认目标状态，再决定是否重试。遇到版本差异时，结合[Forescout 文档中心](https://docs.forescout.com/)对应版本的 Web API、Data Exchange 或 Admin API 插件指南，逐项对照现场请求、实际回执和回读结果。
