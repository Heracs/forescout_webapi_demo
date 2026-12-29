# Forescout Web API Demo

用浏览器演示终端 MAC 地址的申请、审批和撤销。审批时通过 Web API 查询主机信息，通过 DEX FSAPI 更新已有的 Property List。应用使用 Python 标准库和 SQLite，无需安装第三方包。

## 本地启动

建议使用 Python 3.9 至 3.12。当前表单解析依赖标准库中的 `cgi` 模块。

```bash
python3 -m fsc_web_demo
```

1. 打开 [初始化配置](http://127.0.0.1:8000/setup)，填写测试服务器、Web API 和 DEX 账号，以及已创建的演示列表。
2. 在 [用户申请页](http://127.0.0.1:8000/demo/mac-list/request) 提交申请。
3. 在 [管理审批页](http://127.0.0.1:8000/admin/mac-list/requests) 批准、拒绝或撤销申请。批准和撤销会修改实际列表，请使用专用测试环境。

## 使用范围

仅在可信的本地测试环境运行。管理页无需登录，应用连接 Forescout 时未验证服务器证书，本地数据库中的密码可逆。请保留默认的回环监听地址，使用低权限测试账号。启用 HTTPS 前需自行准备本机证书和私钥。

- [快速使用、HTTPS 和数据重置](fsc_web_demo/README-v1.0.md)
- [操作手册](docs/operation-manual-v1.0.md)
- [项目架构](docs/architecture-v1.0.md)
