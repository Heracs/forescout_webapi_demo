# Forescout Web API Demo v1.2.0

用两个场景演示第三方系统如何影响 Forescout 的策略判断。左侧操作业务，右侧查看 API 路径、请求和脱敏回执。策略命中与实际网络效果请在现场核实。

| 演示场景 | API 的作用 | 提前准备 |
|---|---|---|
| [安全事件联动](http://127.0.0.1:8000/demo/security-event) | 模拟 NDR 发现威胁，DEX Hosts 写入风险标识，Web API 读取终端属性 | Forescout 已识别的测试终端、DEX 账号和专用字符串属性。按 MAC 定位、读取候选属性和回读值还需 Web API |
| [MAC 准入登记](http://127.0.0.1:8000/demo/mac-list/request) | 在设备首次接入前提交申请，批准后由 DEX Lists 更新白名单 | DEX 账号和专用 Property List。只演示员工登记时准备 `Demo-Employee` 即可 |

## 启动

将源码包解压到新的可写目录，在包含 `fsc_web_demo` 的目录运行以下命令。

```bash
python3 -m fsc_web_demo
```

建议使用 Python 3.14。应用只用 Python 标准库和 SQLite，无需安装第三方包。Windows 可用 `py -3 -m fsc_web_demo`。指定其他端口可加 `--port 8080`，浏览器地址也要相应修改。按 `Ctrl+C` 停止。

## 第一次演示安全事件

1. 打开 [系统初始化](http://127.0.0.1:8000/setup)，保存并启用测试环境，分别测试 DEX 和 Web API。默认 DEX 测试不写入业务数据。
2. 进入「安全事件联动」，在「Forescout 属性配置」中保存风险等级映射。威胁类型与事件来源可选。该场景无需 Property List。
3. 输入受控终端的 IPv4，先核对原值。点击「上报风险」预览 XML，确认后发送。点击「查询终端属性」查看返回值，在 Forescout Console 核对策略。
4. 演示结束后点击「清除风险」，核对范围并确认。应用逐项清除**全部已映射属性**。再次查询并在 Console 核实恢复情况。

**确认上报、清除、批准、撤销以及可选的四列表检查都会发起真实写入，可能触发策略。** 请使用专用测试数据。管理页面无需登录，密码仅作可逆混淆，请在可信本机运行。建议解压到新目录重新配置。

详见 [操作手册 v1.2](docs/operation-manual-v1.2.md)，包括初始化、属性示例、MAC 审批和异常处理。源码采用 [MIT 许可证](LICENSE)。
