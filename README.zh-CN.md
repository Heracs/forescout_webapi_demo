# Forescout Web API Demo

**v1.5.0** · [English](README.md) | 简体中文 · [版本发布记录](https://github.com/Heracs/forescout_webapi_demo/releases)

新办公区启用后，IP 地址管理系统（IPAM）如何将多个网段一次同步给 Forescout？在「网络网段管理」中，用一次 PUT 创建演示节点并分配网段，再用一次 PUT 清理本次演示。左侧查看网络树，右侧对照 Admin API 请求和脱敏回执。**确认操作会修改所连接的服务器配置。**

## 本机启动

首次安装时，将完整包解压到可写目录，在包含 `fsc_web_demo` 的目录运行以下命令。使用支持 SQLite 的 Python 3.9 或更新版本，推荐 Python 3.14。无需安装第三方包或构建前端。

```bash
python3 -m fsc_web_demo
```

Windows 可用 `py -3 -m fsc_web_demo`。打开[系统初始化](http://127.0.0.1:8000/setup)。需要换端口时加 `--port 8080`，浏览器也使用新端口。按 Ctrl+C 停止。

**覆盖升级**　先查看[升级步骤](docs/operation-manual.zh-CN.md#覆盖升级)，尤其是早期单环境版本的注意事项。停服后备份整个 `data/` 目录。解压以 `-update.zip` 结尾的升级包，将 `__main__.py` 及其同层的所有文件和子目录复制到原来的 `fsc_web_demo/` 内，覆盖同名文件，保留原 `data/`。回到原项目根目录启动，已保存的连接自动生效。使用完整包时也请合并目录，整目录替换可能删除原库。

语言选择位于当前环境右侧。默认英文，浏览器首选语言为 `zh-CN` 或 `zh-Hans-CN` 时自动显示简体中文。手动选择后浏览器会记住偏好。切换语言将刷新当前页面，未保存的输入和查询结果会清空。

## 第一次演示只需 Web API

1. 进入「系统初始化」，填写环境名、Forescout 服务器和 Web API 账号，点击「保存并启用」，再点「测试 Web API」。查询终端和策略需具备对应读取权限，可留空 DEX 和 Admin API 配置。
2. 打开[终端信息查询](http://127.0.0.1:8000/demo/host-query)的「分类查询」，在「设备功能」输入 `Computer` 后点击「查询」。再填入 `Windows` 和 `VMware` 缩小范围。条件区分大小写，可换成现场已有的分类值。
3. 点击某行「详情」，对照 IP 或 MAC，介绍现场已采集的身份、交换机端口或风险信息。点击「返回列表」无需重新查询。
4. 切到「策略查询」，选中策略，先用「全部规则」查询，再选一条子规则查询。对比两次请求与匹配的终端。实际处置效果需在 Forescout 另行核实。

## 可选写入场景

| 场景 | 准备及效果 |
|---|---|
| [网络网段管理](http://127.0.0.1:8000/demo/network-segments) | 保存 Admin API 账号并点击「测试 Admin API」。每行输入一个未占用的 IPv4 CIDR，随 `Demo-IPAM` 一起创建，或追加到已有演示节点。可勾选多个网段一起删除。创建和清理节点会提交**整棵网络树**，请避免并发编辑并[遵守写入间隔](docs/operation-manual.zh-CN.md#5-分配和回收办公区网段)。 |
| [安全事件联动](http://127.0.0.1:8000/demo/security-event) | 为已识别的测试终端准备 DEX 专用字符串属性。预览 XML、上报风险、通过 Web API 回读，最后一次确认逐项清除。 |
| [MAC 准入登记](http://127.0.0.1:8000/demo/mac-list/request) | 准备专用 DEX Property List，例如 `Demo-Employee`。终端离线时也能直接登记，在「登记管理」中删除本次演示成员。 |

**仅在可信实验环境运行。**「测试 DEX」认证通过后会尝试向四个演示列表写入临时值。写操作可能触发策略。清除风险会删除全部已映射的属性值，无法还原旧值。本机页面无需登录，密码使用可逆混淆，自签名服务器证书在首次连接时自动信任。请保护数据目录，分享前检查截图。

[API 技术指南](docs/api-guide.zh-CN.md) · [操作手册](docs/operation-manual.zh-CN.md) · [架构说明](docs/architecture.zh-CN.md) · [MIT 许可证](LICENSE)
