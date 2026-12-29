# Forescout Web API Demo v1.1.0

在设备第一次接入网络前，模拟第三方系统提交 MAC 白名单申请。批准后，Demo 通过 DEX 更新 Forescout Property List。浏览器可同屏查看业务状态、XML 请求和脱敏回执。实际准入效果需在现场核对。

## 启动

将源码解压到新的可写目录，在包含 `fsc_web_demo` 的目录运行以下命令。

```bash
python3 -m fsc_web_demo
```

Windows 可用 `py -3 -m fsc_web_demo`。保持终端打开，按 `Ctrl+C` 停止。端口被占用时可加 `--port 8080` 并相应修改浏览器地址。

应用只使用 Python 标准库和 SQLite，无需安装第三方包。建议使用 Python 3.14。兼容目标为 3.9 至 3.15，本版在 macOS 上通过离线测试的版本为 3.9.6、3.9.25、3.11.14、3.12.12、3.13.11 和 3.14.2。

## 第一次演示

1. 打开 [系统初始化](http://127.0.0.1:8000/setup)，新建环境。MAC 登记只需 DEX 账号。Web API 账号可另行配置，用于登录和查询终端字段。
2. 点击「预览 DEX 零目标请求」查看 XML。默认「测试 DEX」不写入成员。若只演示员工登记，在 Forescout 准备专用列表 `Demo-Employee` 即可。
3. 在 [用户申请](http://127.0.0.1:8000/demo/mac-list/request) 登记受控测试设备，再到 [管理审批](http://127.0.0.1:8000/admin/mac-list/requests) 预览批准请求。预览不连接 Forescout。

**批准、撤销和可选的四列表检查会修改真实列表，可能触发策略。** 请确认当前环境和成员归属，演示结束后核对清理结果。页面无需登录，密码仅在本机可逆混淆保存，请在可信本机运行。旧库不自动迁移，建议在新目录重新配置。

详见 [操作手册 v1.1](docs/operation-manual-v1.1.md)，包含证书核对、接口对照、异常处理和重置步骤。源码采用 [MIT 许可证](LICENSE)。
