# FSC Web Demo 使用说明

这是一个本地 Forescout API 演示工具，用于通过浏览器展示 Web API 与 DEX FSAPI 的基本联动流程。

当前已实现的演示场景：

- 用户提交终端 MAC 加入指定 Forescout Property List 的申请
- 管理员查看申请并点击 `批准` 或 `拒绝`
- 批准时查询终端基础信息，并通过 DEX FSAPI 将 MAC 写入目标 List
- 已批准记录可执行 `撤销`，从目标 List 删除该 MAC

## 环境要求

- Python 3.9 至 3.12
- 不需要 `pip install`
- 仅使用 Python 标准库和 SQLite

## 快速启动

在项目根目录运行：

```bash
python3 -m fsc_web_demo
```

默认访问：

```text
http://127.0.0.1:8000
```

指定端口：

```bash
python3 -m fsc_web_demo --port 8080
```

管理页面无需登录，请保留默认的回环监听地址。

## HTTPS (SSL) 启动

首次使用时，请将本机证书链和私钥分别放在 `fsc_web_demo/ssl_cert/cert.pem` 和 `fsc_web_demo/ssl_cert/key.pem`。仓库不分发这些文件。若仅在本机测试，可在项目根目录使用支持 `-addext` 的 OpenSSL 生成一对短期自签名证书。已有证书时请跳过生成步骤，以免覆盖。

```bash
mkdir -p fsc_web_demo/ssl_cert
(umask 077 && openssl req -x509 -newkey rsa:2048 -sha256 -days 30 -nodes \
  -keyout fsc_web_demo/ssl_cert/key.pem -out fsc_web_demo/ssl_cert/cert.pem \
  -subj "/CN=localhost" -addext "subjectAltName=DNS:localhost,IP:127.0.0.1")
python3 -m fsc_web_demo --ssl
```

访问 `https://127.0.0.1:8443`。浏览器默认不信任自签名证书。也可使用受信任的本地证书，并用 `--port` 指定端口。

## 首次配置

打开：

```text
http://127.0.0.1:8000/setup
```

填写：

- Forescout 服务器地址
- Web API 用户名和密码
- DEX FSAPI 用户名和密码
- Demo 可用 List，逗号分隔，例如 `Employee,Supplier`

建议操作顺序：

1. 填写全部配置
2. 点击 `保存配置`
3. 点击 `测试 Web API`
4. 点击 `测试 DEX`

配置保存在本地 SQLite：

```text
fsc_web_demo/data/demo.sqlite3
```

密码以简单混淆方式保存。该方式不是加密，仅用于避免本地明文展示。

## 页面路径

| 页面 | 路径 |
|------|------|
| 初始化配置 | `/setup` |
| 用户申请 | `/demo/mac-list/request` |
| 管理审批 | `/admin/mac-list/requests` |

根路径 `/` 会跳转到用户申请页。如果还没有完成配置，页面会提示先进入初始化配置。

## 演示流程

1. 进入 `/demo/mac-list/request`
2. 填写申请人、部门、MAC 地址、目标 List 和用途
3. 提交后系统校验并规范化 MAC 地址
4. 管理员进入 `/admin/mac-list/requests`
5. 对 pending 申请点击 `批准` 或 `拒绝`
6. 批准时系统调用 DEX FSAPI 写入 Forescout List
7. 已批准记录可点击 `撤销`

支持的 MAC 输入格式包括：

```text
020000abcdef
020000ABCDEF
02:00:00:ab:cd:ef
02-00-00-AB-CD-EF
02.00.00.ab.cd.ef
```

系统会统一规范化为 12 位小写十六进制字符串，例如：

```text
020000abcdef
```

## 状态说明

| 状态 | 含义 |
|------|------|
| pending | 待审批 |
| approved | 已批准，MAC 已加入 List |
| rejected | 已拒绝 |
| revoked | 已撤销，MAC 已从 List 删除 |
| api_failed | API 调用失败 |

## 重置数据

只删除数据库文件即可，不建议删除整个 `data` 目录：

```bash
rm -f fsc_web_demo/data/demo.sqlite3 fsc_web_demo/data/demo.sqlite3-shm fsc_web_demo/data/demo.sqlite3-wal
python3 -m fsc_web_demo
```

重置后需要重新进入 `/setup` 填写配置。

## 本地测试

基础测试：

```bash
python3 tests/test_mac.py
python3 tests/test_security.py
python3 tests/test_storage.py
python3 tests/test_template.py
python3 tests/test_server.py
```

SSL 手动验证：

```bash
python3 -m fsc_web_demo --ssl --port 8443 &
curl --cacert fsc_web_demo/ssl_cert/cert.pem -i https://127.0.0.1:8443/
kill %1
```

真实 Forescout 集成测试读取本地 `.forescout-test.env`，每行一个 `名称=值`。请设置 `FORESCOUT_SERVER`、`FORESCOUT_WEBAPI_USERNAME`、`FORESCOUT_WEBAPI_PASSWORD`、`FORESCOUT_DEX_USERNAME` 和 `FORESCOUT_DEX_PASSWORD`。查询测试还需要 `FORESCOUT_TEST_MAC`，填写测试环境中已知的 12 位十六进制 MAC。请勿提交或打包此文件。

```bash
python3 tests/test_forescout.py
```

编译检查：

```bash
PYTHONPYCACHEPREFIX=/private/tmp/fsc_webapi_pycache python3 -m compileall -q fsc_web_demo tests
```

## 安全说明

- 不要把 `.forescout-test.env` 放进压缩包或提交到 git
- 不要把真实密码、JWT、完整 Basic 认证请求头 写进文档或日志
- UI 和 API 调试日志会对密码、JWT、Basic Auth 进行脱敏
- 本工具只适合本地 Demo，不适合生产环境保存高敏感凭据

## 更多文档

完整操作手册见：

```text
docs/operation-manual-v1.0.md
```
