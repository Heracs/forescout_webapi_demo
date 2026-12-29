# Forescout Web API Demo 快速使用 v1.2

适用应用 v1.2.0 · [操作手册](../docs/operation-manual-v1.2.md) · [架构说明](../docs/architecture-v1.2.md)

在项目根目录运行 `python3 -m fsc_web_demo`，访问 [系统初始化](http://127.0.0.1:8000/setup)。管理页面无需登录，请仅在可信本机使用。保存并启用环境后核对当前环境名称与证书，再测试所需接口。

## 安全事件联动

在 Forescout 准备一个已有 IPv4 的测试终端和专用的 DEX 单值字符串属性。每个属性的 Account 要与当前 DEX Account Name 一致。

1. 打开 [安全事件联动](http://127.0.0.1:8000/demo/security-event)，手填 Property Tag，或点击「读取 Forescout 属性」选择候选，保存属性配置。只映射风险等级即可演示。
2. 输入 IPv4，或按 MAC 定位。先核对属性原值。点击「上报风险」，对照 XML 检查终端、属性和风险等级，再确认发送。
3. 点击「查询终端属性」，对照 JSON 中的实际值。到 Forescout Console 检查策略命中。
4. 点击「清除风险」并确认，逐项清除全部已映射属性的值。重新查询并在 Console 核实结果。清除不会恢复覆盖前的属性值。

只用 DEX 即可按 IPv4 上报和清除。读取候选、按 MAC 定位和查询终端属性需要 Web API。

## MAC 准入登记

在 Forescout 预建专用列表，例如 `Demo-Employee`。用不在该列表中的测试 MAC [提交申请](http://127.0.0.1:8000/demo/mac-list/request)，再到 [管理审批](http://127.0.0.1:8000/admin/mac-list/requests) 预览 XML，批准后核对远端列表。结束时确认成员归属再撤销。无需 Web API 或终端在线。

## 离线回归

开发仓库根目录运行 `python3 tests/run_tests.py`。默认使用临时副本并阻断外连。源码交付包不含测试和本机数据。勿分享已运行的程序目录。
