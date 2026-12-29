# FSC Web Demo 操作手册

## 1. 项目用途

FSC Web Demo 是一个本地浏览器演示工具，用于展示 Forescout API 能力。

当前核心场景是 MAC List 申请审批：

1. 普通用户提交一个终端 MAC 加入指定 Forescout Property List 的申请
2. 管理员在审批页查看申请
3. 管理员点击 `批准` 后，系统通过 DEX FSAPI 调用 Forescout，将 MAC 写入目标 List
4. 管理员点击 `拒绝` 时不调用 Forescout API
5. 已批准记录可点击 `撤销`，系统通过 DEX FSAPI 从目标 List 删除该 MAC

## 2. 部署包内容

项目包含应用源码、测试、使用说明、架构文档和许可证。首次启动会创建本地数据库。HTTPS 所需的证书和私钥由使用者在本机准备，详见[快速使用说明](../fsc_web_demo/README-v1.0.md)。

## 3. 启动服务

在项目根目录运行：

```bash
python3 -m fsc_web_demo
```

默认监听：

```text
http://127.0.0.1:8000
```

指定端口：

```bash
python3 -m fsc_web_demo --port 8080
```

管理页面无需登录，请保留默认的回环监听地址。

停止服务：

```text
在启动服务的终端按 Ctrl+C
```

## 4. 初始化配置

打开：

```text
http://127.0.0.1:8000/setup
```

填写字段：

| 字段 | 说明 |
|------|------|
| Forescout 服务器地址 | Forescout Enterprise Manager 的 IP 或域名 |
| Web API 用户名 | 用于 Web API 登录和终端信息查询 |
| Web API 密码 | Web API 用户密码 |
| DEX FSAPI 用户名 | DEX Web Service 账号 |
| DEX FSAPI 密码 | DEX Web Service 密码 |
| Demo 可用 List | 逗号分隔，例如 `Employee,Supplier` |

推荐流程：

1. 填写所有字段
2. 点击 `保存配置`
3. 点击 `测试 Web API`
4. 点击 `测试 DEX`

如果测试按钮提示未填写服务器地址，通常说明配置未保存或当前页面仍在使用旧版本服务。请刷新页面、重新保存配置，并确认服务已用最新代码重启。

## 5. Web API 测试按钮

`测试 Web API` 会执行：

1. `POST https://{server}/api/login`
2. 如果登录成功，再调用 `GET /api/hostfields` 验证 token 可用

成功时日志显示登录成功和字段数量。日志会隐藏密码和 JWT。

常见失败原因：

- 服务器地址错误
- Web API 插件未启用
- Web API 用户名或密码错误
- 客户端 IP 不在 Forescout Web API 允许范围
- 网络不可达或证书/HTTPS 链路异常

## 6. DEX FSAPI 测试按钮

`测试 DEX` 会访问：

```text
POST https://{server}/fsapi/niCore/Lists
```

它使用 Basic Auth 认证，向 `_test_connectivity` 发送添加测试值的请求，请仅在专用演示环境操作。若认证通过但测试 List 不存在，系统会将其视为 DEX FSAPI 已连通、认证通过，不会要求真实存在 `_test_connectivity` 这个 List。

常见失败原因：

- DEX Web Service 账号或密码错误
- 客户端 IP 不在 DEX 允许范围
- DEX 插件未启用
- Forescout 服务器地址错误

## 7. 用户申请流程

打开：

```text
http://127.0.0.1:8000/demo/mac-list/request
```

填写：

- 申请人姓名
- 申请人部门
- 终端 MAC 地址
- 目标 List
- 用途，可留空，默认 `Demo测试`

MAC 支持格式：

```text
020000abcdef
020000ABCDEF
02:00:00:ab:cd:ef
02-00-00-AB-CD-EF
02.00.00.ab.cd.ef
```

系统会规范化为：

```text
020000abcdef
```

同一个 `MAC + List` 在 pending 状态下不能重复提交。

## 8. 管理审批流程

打开：

```text
http://127.0.0.1:8000/admin/mac-list/requests
```

待审批记录可执行：

- `批准`
- `拒绝`

批准时：

1. 系统尝试通过 Web API 查询 MAC 对应终端信息
2. 查询成功则在日志中显示基础信息
3. 查询失败不阻止审批
4. 系统通过 DEX FSAPI `add_list_values` 将 MAC 加入目标 List
5. 成功后状态变为 `approved`
6. 失败后状态变为 `api_failed`

拒绝时：

1. 不调用 Forescout API
2. 状态变为 `rejected`

撤销时：

1. 只有 `approved` 记录可撤销
2. 系统通过 DEX FSAPI `delete_list_values` 删除该 MAC
3. 成功后状态变为 `revoked`

## 9. 状态含义

| 状态 | 含义 |
|------|------|
| pending | 待审批 |
| approved | 已批准，MAC 已加入 List |
| rejected | 已拒绝 |
| revoked | 已撤销，MAC 已从 List 删除 |
| api_failed | API 调用失败 |

## 10. 重置数据

只删除 SQLite 数据库文件，不要删除整个 `data` 目录：

```bash
rm -f fsc_web_demo/data/demo.sqlite3 fsc_web_demo/data/demo.sqlite3-shm fsc_web_demo/data/demo.sqlite3-wal
python3 -m fsc_web_demo
```

重置后：

- 配置会清空
- 申请记录会清空
- API 日志会清空
- 需要重新进入 `/setup` 填写配置

## 11. 测试

基础测试：

```bash
python3 tests/test_mac.py
python3 tests/test_security.py
python3 tests/test_storage.py
python3 tests/test_template.py
python3 tests/test_server.py
```

集成测试：

```bash
python3 tests/test_forescout.py
```

集成测试需要本地 `.forescout-test.env`。该文件不得提交或打包。

编译检查：

```bash
PYTHONPYCACHEPREFIX=/private/tmp/fsc_webapi_pycache python3 -m compileall -q fsc_web_demo tests
```

## 12. 打包发布

先核查当前提交中的文件名和内容。确认不含本地配置、数据库、私钥、日志、内部资料和真实凭据后，在项目根目录执行以下命令，仅打包已审查的提交。

```bash
git archive --format=zip -o fsc_web_demo.zip HEAD
unzip -l fsc_web_demo.zip
```

## 13. 安全注意事项

- 不要在文档、日志、截图或最终交付包里保存真实密码
- 不要保存完整 JWT 或 Basic 认证请求头
- `.forescout-test.env` 只用于本地集成测试
- SQLite 中保存的密码只是混淆，不是强加密
- 该工具仅用于本地 Demo，不应用于生产环境凭据管理
