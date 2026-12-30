# Forescout Web API Demo architecture

**v1.5.0** · [简体中文](architecture.zh-CN.md) · [README](../README.md) · [API integration guide](api-guide.md) · [Operation manual](operation-manual.md)

The browser talks to a local Python service. Only that service connects to Forescout. Web API reads hosts and policies, DEX updates host properties and list membership, and Admin API reads the network tree and manages the demo node and its ranges.

## Request flow

Run `python3 -m fsc_web_demo` from the project root. The demo uses the Python standard library, SQLite and native browser JavaScript. It has no build step. Paths below are relative to `fsc_web_demo/`.

| Component | Responsibility |
|---|---|
| `__main__.py`, `config.py`, `server.py` | Start a loopback-only HTTP server, check the host, request origin and form, then dispatch the local route. |
| `views.py`, `template.py`, `static/app.js`, `static/app.css` | Render the page, handle actions and show results alongside the calls that produced them. |
| `i18n.py`, `locales/en.json`, `locales/zh-CN.json` | Select the language per request and supply translated labels to Python and JavaScript. |
| `actions.py`, `mac.py`, `storage.py` | Check the active environment, manage registrations and cleanup, validate MAC addresses and persist local state. |
| `host_query.py`, `events.py`, `hosts.py` | Handle read-only host searches, property mapping, event previews and DEX Hosts operations. |
| `segments.py` | Validate subnet batches, check the preview, prepare a tree or leaf update and verify the readback. |
| `forescout.py`, `security.py` | Build product requests, handle authentication and HTTPS, interpret responses and prepare redacted copies. |

The local server accepts URL-encoded UTF-8 forms up to 64 KiB. A JSON result includes `success`, `message`, `data` and ordered `api_calls`. Check the business result and each call even when the local HTTP status is 200.

## Network Segments

The page at `/demo/network-segments` simulates an IPAM client. Each operation signs in through `POST /fsum/oauth2.0/token` and uses the returned Bearer token for its Admin API calls.

| Local POST route | Input | Forescout calls after authentication |
|---|---|---|
| `/api/setup/test-adminapi` | Setup form | Read the tree and report node and range counts |
| `/api/scenario/network-segments` | Empty form | `GET /adminapi/segments` |
| `/api/scenario/network-segments/preview` | `operation` and newline-separated `value` for `create`, `add` and `delete`. Omit `value` for `remove` | Read the full tree. For range actions, also call `GET /adminapi/segments/Demo-IPAM`. Build the PUT preview locally |
| `/api/scenario/network-segments/confirm` | Same fields plus the preview’s `revision` | Repeat the reads, check the preview, send one `PUT /adminapi/segments` if valid, then read back the tree or leaf |

The browser sends only the action, its parameters and the active environment headers. The server constructs the PUT from the latest Forescout data.

- **Creation and cleanup** submit the entire `*root` tree. If the name is absent throughout the tree, `create` appends `Demo-IPAM` with the initial subnets directly under the root. The `remove` action deletes that node and its remaining ranges. The server rechecks the entire tree on confirmation and verifies it after the PUT.
- **Batch additions and deletions** submit only the unique `Demo-IPAM` leaf. Both `create` and `add` take one IPv4 CIDR per line. An invalid entry, duplicate or known overlap blocks the entire batch. The `delete` action takes one selected range per line as returned by Forescout. After a leaf update, the server verifies the description and all ranges. An empty leaf can omit `nodes` and `ranges`.

The running process tracks a newly created node by environment ID, Forescout server, Admin API username and a digest of the last verified node. A restart clears this record. Changes to the environment version invalidate old previews but preserve cleanup eligibility when the identity and node still match.

The local write lock cannot prevent a different client from changing the tree between the last read and PUT. Avoid concurrent edits. The demo does not retry writes automatically.

## Host Query

The page at `/demo/host-query` posts to the local routes below. For each operation the backend logs in via `POST /api/login` and uses the returned JWT for one Web API read.

| Local POST route | Input | Forescout GET request |
|---|---|---|
| `/api/scenario/host-query` | `address` (IPv4 or MAC). List rows with both also send `expected_mac` for local comparison | `/api/hosts/{kind}/{address}` without a field filter |
| `/api/scenario/host-query/classification` | One to three nonempty classification values | `/api/hosts` with URL-encoded filter parameters |
| `/api/scenario/host-query/policies` | Empty form | `/api/policies` |
| `/api/scenario/host-query/policy` | A signed decimal `matchRuleId` | `/api/hosts?matchRuleId={id}` |

- **Classification.** The backend accepts only `prim_classification`, `os_classification` and `vendor_classification`. It preserves case, combines supplied conditions with AND and rejects an empty search before login.
- **Policy.** Opening the policy tab loads the catalog on demand. The current page reuses it until refresh or an environment change. Choosing **All rules** sends the parent `policyId`. Choosing a specific rule sends its `ruleId`. Python supplies decimal strings to the selectors and formats the JSON for display so JavaScript cannot round large IDs. A match describes membership at query time. It does not prove enforcement.
- **Results.** Both searches read `hosts[]`. An empty array means no matches. A missing or invalid array is an error. The displayed count covers this response only. Opening one row requests that host's details, preferring valid IPv4 and falling back to valid MAC. Rows without a usable address cannot open details. There is no automatic per-host lookup.
- **Details.** The backend checks the returned identity and removes credentials and service links. The browser renders `host.fields` from the same response. The copy controls replace query values and addresses with placeholders and return a path and count for the response. The on-screen details may still identify devices.

## Existing operations

| Scenario | Flow and effect |
|---|---|
| Setup | Web API testing logs in and reads `/api/hostfields`. DEX uses Basic authentication and an empty list target first. After authentication, the setup button checks four demo lists by adding temporary MACs and removing confirmed additions. These checks can trigger policies. |
| MAC registration | Registration and deletion call `POST /fsapi/niCore/Lists` directly. The device can be offline. An uncertain response requires checking the original list before retrying. Local status checks do not contact Forescout. |
| Security events | Web API discovers `fsapi_<Tag>` properties and reads host values. Previews build XML locally. After confirmation, DEX sends all supplied values in one update to `POST /fsapi/niCore/Hosts`. Clearing sends one delete request per mapped property to the same endpoint. MAC targets are checked against the previewed IP before writing. Clearing stops on the first failed or uncertain response. |

The demo does not edit policies or trigger policy rechecks. Site policies determine the actual network action.

## Language, state and safety

A manual language choice is saved in the `fsc_lang` cookie. Otherwise only a first preference of `zh-CN` or `zh-Hans-CN` selects Simplified Chinese. English is the fallback. Open tabs send `X-Demo-Language` with local API requests. Switching language reloads the page without resubmitting actions. User data and previously saved summaries keep their original text.

Query requests carry `X-Environment-Id` and `X-Environment-Version`. The service checks both before and after the remote operation and returns HTTP 409 for a stale environment. The browser discards late results after search inputs change.

A file lock allows one instance per data directory. SQLite uses short transactions and releases connections during remote calls. The v1.4.0 schema in `data/demo.sqlite3` is unchanged. `settings` holds the active environment, mappings and per-environment Admin API credentials and latest test summary. `environments` holds server details, Web API and DEX credentials and test summaries. `requests` holds registrations and `api_logs` holds operation summaries and cleanup markers. The service does not persist tokens, network trees, subnet change history or query response bodies.

Use a trusted demo machine and network. The local UI has no login. Stored passwords are reversibly obfuscated. Local HTTP defaults to port 8000. `--ssl` uses your certificate and key on port 8443 by default. Outbound HTTPS uses port 443. Existing certificate pins are honored. Otherwise system validation runs first. For a self-signed leaf certificate, the demo trusts the first certificate for that server in the current process and blocks changed certificates before sending credentials. Response limits are 8 MiB for Web API and Admin API and 1 MiB for DEX.

Before converting an older database, the service takes the instance lock and binds the local port. If HTTPS is enabled, it also loads the local certificate and private key first. The service uses the database in place and checks committed changes in a nonempty SQLite write-ahead log (WAL). For a recognized three-table database, it converts saved connections and archives old registrations and API logs in a single transaction. An unknown schema stops startup. See [Upgrading](operation-manual.md#upgrading) for path selection and backups.

## Verification

In a development checkout, `python3 -IB tests/run_tests.py` runs a temporary offline copy with external connections blocked. It uses synthetic data. The optional `--live` mode uses separate test settings for Web API login, fields, optional single-host checks and DEX authentication without list targets. Classification, policy reads and Admin API require separate verification.
