# FSC WebAPI 项目架构

## 概览

应用使用 Python 标准库和 SQLite。`__main__.py` 解析命令行参数，`server.py` 通过多线程 HTTP 服务处理页面和 JSON 请求。

| 模块 | 职责 |
|---|---|
| `config.py`、`security.py` | 路径、超时、凭据混淆和日志脱敏 |
| `mac.py` | MAC 地址校验与规范化 |
| `storage.py` | SQLite 配置、申请记录和日志 |
| `template.py`、`views.py` | 页面、表单及浏览器交互 |
| `forescout.py` | Web API 登录与查询、DEX FSAPI 列表更新 |

## 数据库模型（3 张表，SQLite）

```mermaid
erDiagram
    settings {
        TEXT key PK "配置键名"
        TEXT value "配置值（密码混淆存储）"
    }

    requests {
        INTEGER id PK "自增主键"
        TEXT applicant "申请人"
        TEXT department "部门"
        TEXT mac_raw "原始 MAC 输入"
        TEXT mac_normalized "规范化 MAC（12 位小写十六进制）"
        TEXT list_name "目标列表名"
        TEXT purpose "用途"
        TEXT status "pending/approved/rejected/revoked/api_failed"
        TEXT created_at "创建时间"
        TEXT updated_at "更新时间"
    }

    api_logs {
        INTEGER id PK "自增主键"
        INTEGER request_id FK "关联 requests.id"
        TEXT action "操作类型"
        TEXT details "JSON 详情"
        TEXT created_at "创建时间"
    }

    requests ||--o{ api_logs : "1 对多"
```

## 页面和接口

| 方法 | 路径 | 用途 |
|---|---|---|
| GET | `/`、`/demos` | 跳转到申请页 |
| GET | `/setup` | 初始化配置 |
| POST | `/setup/save` | 保存配置 |
| POST | `/api/setup/test-webapi`、`/api/setup/test-dexfsapi` | 测试两个 API |
| GET | `/demo/mac-list/request` | 申请页 |
| GET | `/admin/mac-list/requests`、`/demo/mac-list/admin` | 审批页 |
| GET | `/api/scenario/mac-list/requests` | 查询申请 |
| POST | `/api/scenario/mac-list/submit` | 创建申请 |
| POST | `/api/scenario/mac-list/{id}/approve`、`…/{id}/reject`、`…/{id}/revoke` | 批准、拒绝或撤销 |

## 请求生命周期（以"批准"为例）

```mermaid
sequenceDiagram
    participant Browser
    participant Server as server.py
    participant Storage as storage.py
    participant FS as forescout.py
    participant FSC as Forescout 服务器

    Browser->>Server: POST /api/scenario/mac-list/3/approve
    Server->>Storage: get_request_by_id(3)
    Storage-->>Server: {id:3, mac:"020000abcdef", list:"Employee", ...}

    Note over Server: best-effort MAC 查询
    Server->>FS: webapi_login(server, user, pwd)
    FS-->>Server: JWT token
    Server->>FS: webapi_lookup_mac(server, token, mac)
    FS->>FSC: GET /api/hosts/mac/020000abcdef?fields=...
    FSC-->>FS: host info JSON
    FS-->>Server: {ip, mac, fields}

    Note over Server: 核心操作：调 FSAPI 加列表值
    Server->>FS: fsapi_add_list_value(server, du, dp, "Employee", "020000abcdef")
    FS->>FSC: POST /fsapi/niCore/Lists (XML: add_list_values)
    FSC-->>FS: XML response (FSAPI_OK)
    FS-->>Server: {success: true, log: "..."}

    Server->>Storage: update_request_status(3, "approved")
    Server->>Storage: add_api_log(3, "fsapi_add_list", ...)
    Server-->>Browser: 审批结果和日志（JSON）
```

## 双 API 通道

| | Web API | DEX FSAPI |
|---|---|---|
| 认证 | 表单登录 → JWT | HTTP Basic Auth |
| 格式 | JSON (HAL) | XML |
| 用途 | 登录验证、主机信息查询 | 列表值增删 |
| 端点 | `/api/login`, `/api/hosts/mac/{mac}` | `/fsapi/niCore/Lists` |

## 运行边界

主机信息查询失败时，系统仍会尝试更新列表。拒绝申请仅更新本地状态。撤销调用 DEX FSAPI 删除列表值。本地数据库用可逆方式保存凭据，请勿将数据库和运行日志打包。
