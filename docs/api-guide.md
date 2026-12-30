# Forescout API Integration Guide

**v1.4.0** · English | [简体中文](api-guide.zh-CN.md) · [Quick start](../README.md) · [Operations manual](operation-manual.md)

## Choose the interface by the question

| Customer question | Plugin and authentication | Request | What the response establishes |
|---|---|---|---|
| Which devices run Windows? | Web API account, JWT | `GET /api/hosts?os_classification=Windows` | Hosts returned for this filter |
| Which devices match a rule? | Web API, JWT | `GET /api/policies` then `GET /api/hosts?matchRuleId=…` | Current matches for one policy or rule |
| Who is behind an alert IP? | Web API, JWT | `GET /api/hosts/ip/{ip}` | Identity and collected properties visible to this account |
| Can an NDR alert trigger a policy? | DEX account, Basic | `POST /fsapi/niCore/Hosts` | Processing of a property update or deletion |
| Can a device be registered before it connects? | DEX account, Basic | `POST /fsapi/niCore/Lists` | Processing of a list member change |
| Can IPAM read the network tree? | Admin API account, OAuth | `GET /adminapi/segments` | Network configuration. Research only |

The examples use synthetic data and omit unrelated fields. The server calls Forescout over HTTPS on port 443. Keep path capitalization. Both searches were verified against a live lab system during release testing. DEX examples reflect earlier lab observations and simulated regression tests. Check permissions and plugin versions in each deployment.

### First distinguish the local request

The browser sends `POST /api/scenario/host-query/classification` to the local demo with a form such as `os_classification=Windows`. The local server signs in and sends the corresponding GET to Forescout. Other local suffixes are `/policies` for the catalog and `/policy` for matching. With no suffix the route takes `address` for one host. When a row provides both IP and MAC, the browser also sends `expected_mac` for a local identity check. These routes require the current demo environment and are only used by the UI.

```json
{"success":true,"message":"OK","data":{"hosts":[]},"api_calls":[{"method":"GET","path":"/api/hosts?os_classification=Windows","http_status":200,"outcome":"success"}]}
```

This local response excerpt shows a successful search with no matches. Check `success` and each `api_calls` entry even when the browser receives HTTP 200. The right panel shows the external request and a filtered response. Copied list results contain the path template and counts only. Review screenshots separately.

## Web API · read hosts and policies

### 1. Sign in and discover fields

```http
POST /api/login
Content-Type: application/x-www-form-urlencoded

username=<url-encoded-user>&password=<url-encoded-password>
```

The observed response was HTTP 200 with a JWT in the body, represented here as `<JWT>`. Pass the token directly in `Authorization` on subsequent GET requests in this deployment. Do not prefix it with `Bearer`. The demo signs in for each operation. Never copy real tokens into documentation.

```http
GET /api/hostfields
Accept: application/hal+json
Authorization: <JWT>
```

```json
{"hostFields":[{"name":"os_classification","type":"tree_path"},{"name":"fsapi_Demo_Risk_Level","label":"Demo Risk Level","type":"string"}]}
```

The example shows a sample of the Forescout response. The demo’s API panel previews only field names (`name`). The mapping step also uses `label` and `type` to identify candidates. All subsequent Web API GET examples use the same `Accept: application/hal+json` header.

Check for a `hostFields` array. A successful field lookup shows catalog access. Host, policy and DEX write rights require separate checks. In the lab, `label` was the display name, `name` the Web API key, and `Demo_Risk_Level` the DEX Property Tag. A display label alone is insufficient to derive a Tag.

### 2. Narrow the host list

```http
GET /api/hosts?prim_classification=Computer&os_classification=Windows&vendor_classification=VMware
Authorization: <JWT>
```

```json
{"hosts":[{"hostId":42,"ip":"192.168.1.100","mac":"020000abcdef","ipv6":[]}]}
```

Use any nonempty combination of Function (`prim_classification`), Operating System (`os_classification`) and Vendor and Model (`vendor_classification`). The separate `vendor` field describes the network adapter. Enter the original keyword or tree path. The demo URL-encodes values and omits empty filters. In lab tests, partial paths matched, case mattered and combining filters returned their intersection. Verify against the exact classification values at your site.

HTTP 200 plus `{"hosts":[]}` means no matches. A missing or invalid `hosts` array is an error. The count covers this response only. No detail request is made until you choose a row.

### 3. Follow a policy to the matching hosts

```http
GET /api/policies
Authorization: <JWT>
```

```json
{"policies":[{"name":"Managed devices","policyId":9007199254740993,"rules":[{"name":"Needs review","ruleId":-9007199254740995}]}]}
```

Select **All rules** to use the parent `policyId`. For a specific rule use its `ruleId` instead. Both go in `matchRuleId`. Keep the sign and all digits. The demo uses Python integers to parse the response and decimal strings for browser selections. A JavaScript Number can silently change these IDs.

```http
GET /api/hosts?matchRuleId=-9007199254740995
Authorization: <JWT>
```

```json
{"hosts":[{"ip":"192.168.1.100","mac":"020000abcdef"}]}
```

Compare the host lists for the parent and child. They reflect current matches. This operation does not recheck policies. Verify actions such as VLAN changes independently in the console and on the network.

### 4. Inspect one host or read a risk property

```http
GET /api/hosts/ip/192.168.1.100
Authorization: <JWT>
```

```json
{"host":{"ip":"192.168.1.100","mac":"020000abcdef","fields":{"online":{"value":"true"},"fsapi_Demo_Risk_Level":{"value":"HIGH"}}}}
```

An alternative is `GET /api/hosts/mac/020000abcdef`. For a focused read use `GET /api/hosts/ip/192.168.1.100?fields=ip,mac,fsapi_Demo_Risk_Level`. Check `host` and the requested identity before reading `fields`. Values can include timestamps, lists or nested objects. An absent property may be uncollected, unavailable to this account or unset.

## DEX · send XML to Forescout

Use the DEX **CounterACT Web Service** account. Both paths below use `Content-Type: application/xml` and `Authorization: Basic <base64>`. The encoded input is `username@account:password`, where account is the DEX Account Name. Use HTTPS and keep the encoded value private. No Web API JWT is involved in the write.

### Hosts · report a risk signal

Prepare a dedicated single-value string property, for example **Demo Risk Level**, with Tag `Demo_Risk_Level` assigned to this DEX account. Use `POST /fsapi/niCore/Hosts` with the following body for an identified host.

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

Check HTTP 200, the XML status and the reported count when available. A processed value may equal the old value. Use Web API to read the field back, then check policy matches and the actual action separately. When starting from a MAC, this demo resolves it to IPv4 and rechecks the address before a write.

To clear a property, send the following XML to the same endpoint. The demo submits one delete per mapped Tag, stopping on failure or uncertainty. A successful deletion returns `FSAPI_OK` with a deletion message. Clearing removes values, including mapped properties omitted from the latest update. It cannot restore prior data.

```xml
<FSAPI TYPE="request" API_VERSION="1.0">
  <TRANSACTION TYPE="delete">
    <HOST_KEY NAME="ip" VALUE="192.168.1.100"/>
    <PROPERTIES><PROPERTY NAME="Demo_Risk_Level"/></PROPERTIES>
  </TRANSACTION>
</FSAPI>
```

### Lists · register an offline device

Use `POST /fsapi/niCore/Lists`. The selected Property List must already exist. For a single device the request looks like this.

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

To remove the demo member, change the transaction type to `delete_list_values` and keep the original list and value. Verify HTTP 200, `FSAPI_OK` and a consistent receipt. A repeated add can succeed. The demo cannot infer ownership or network access from that receipt. Only remove known demo members.

**Test DEX** first uses `add_list_values` with an empty `<LISTS/>`. The observed success receipt reported zero lists. This step has no target and needs no custom host property or list. The same button then tests four dedicated lists with temporary MACs. It deletes a test value only after a confirmed addition. HTTP 200 plus `FSAPI_OK` confirms that test deletion unless the receipt contradicts the requested operation, list or MAC. These probes can trigger policies. Missing lists affect the corresponding MAC scenario only.

## Admin API · network segment research

This section documents feasibility only. The demo has no Admin account form or network tree controls. Use a dedicated Admin API identity. The [Forescout Admin API command reference](https://docs.forescout.com/modules-plugins/core-extensions/admin-api-plugin/admin-api-plugin/command-reference-link.html) describes the OAuth token endpoint and segment resources. Follow the installed version for client settings and update intervals.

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

Read the root or the named subtree. Follow `node.nodes` for children and `ranges` for address ranges. Earlier lab testing read both scopes and used `PUT /adminapi/segments` to add and remove a range on an existing empty leaf. The final tree was compared with the original. Treat an update as replacement of the submitted subtree. An incomplete payload can lose existing content. Creating and deleting tree nodes and the minimum enforced update interval were not tested.

## When responses differ

A 401 or 403 calls for checking the account, token and permissions for that specific interface. If an XML status contradicts HTTP success, inspect the transaction and business code. After a timeout on a write, check the target before repeating it. For version differences, compare the exact request, product response and readback with the installed Web API or Data Exchange Plugin configuration guide in the [Forescout documentation portal](https://docs.forescout.com/).
