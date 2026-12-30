# Forescout Web API Demo operations manual

v1.4.0 · [简体中文](operation-manual.zh-CN.md) · [Quick start](../README.md) · [API integration guide](api-guide.md)

For a first demo, start with **read-only Web API queries**. Find a group of devices, then inspect one host’s network location and security information. Add DEX when you want to show how an external system can send information back to Forescout.

| Customer question | Where to go | Effect on Forescout |
|---|---|---|
| Which devices share several characteristics? | Host Query → Classification | Read only |
| Which hosts match a policy or rule? | Host Query → Policy | Read only, no policy recheck |
| Which device generated an alert? | Host Query → Single host | Read only |
| How can an external alert inform a policy? | Security Events | Updates or clears host properties after confirmation |
| Can I register a device before it connects? | MAC Registration | Adds a list member on submission and removes it on confirmed deletion |

## 1. Start and configure the demo

Extract the package to a new, writable directory on a trusted demo machine. From the directory containing `fsc_web_demo`, run `python3 -m fsc_web_demo` or `py -3 -m fsc_web_demo` on Windows. Open [Setup](http://127.0.0.1:8000/setup). Only one instance can use a given data directory. Press `Ctrl+C` to stop it.

- English is the default. The demo opens in Simplified Chinese when the browser’s preferred language is `zh-CN` or `zh-Hans-CN`. The language selector sits to the right of the current environment. The browser remembers your choice. Switching reloads the page and clears unsaved input and displayed calls without replaying writes.
- To change the local port, add `--port 8080`. For local HTTPS, place a browser-trusted certificate chain matching the local address and its private key in `fsc_web_demo/ssl_cert/cert.pem` and `key.pem` respectively. Start with `--ssl` to use port `8443` by default. Outbound connections to Forescout always use HTTPS on port 443.
- Enable the relevant plugins in Forescout and allow the demo machine’s source IP. Enter a unique environment name and the server IPv4 address, such as `192.168.1.10`, or hostname without an API path. Replace the example addresses and names with your own test data.
- Enter at least one complete set of credentials and click **Save and activate**. Use **Save settings** when editing. Connection tests use the current form without saving it. For a different server, choose **New environment** and switch under **Manage environments**. Leave passwords blank to reuse them only when the server, account details and DEX Account Name are unchanged.

| Goal | Account and permissions | How to check |
|---|---|---|
| Read hosts, policies and properties | Web API username and password with appropriate read access | **Test Web API** signs in and retrieves the field catalog. Run a host and policy query to verify those permissions |
| Register MACs or report and clear risks | DEX Account Name, username and password with Lists or Hosts access and permissions on the target objects | **Test DEX** authenticates and then checks four lists. Verify Hosts writes separately using dedicated properties |

**Test DEX performs real writes that may trigger policies.** Even with unsaved settings, successful authentication using an empty list request starts a check of each dedicated list below. The demo adds a different random test MAC to each list and attempts deletion only after a confirmed new addition. Previews send nothing.

| List | Registration scenario |
|---|---|
| `Demo-Employee` | Employee devices |
| `Demo-Supplier` | Supplier devices |
| `Demo-IoT` | IoT devices and printers |
| `Demo-Exception` | Access exceptions |

A missing list affects only its registration scenario. Security events work without these lists. HTTP 200 with `FSAPI_OK` confirms test MAC removal. If the response identifies a different list or MAC, the demo flags the mismatch for review. If cleanup is uncertain, check the original server, list and temporary MAC. For unsaved settings, note the details before leaving the page. For saved settings, verify the value is gone, then click **Confirm removal** under **Temporary MACs pending removal**. This updates only the local record.

## 2. Find hosts through Web API

Open [Host Query](http://127.0.0.1:8000/demo/host-query). Use the controls on the left. The **API Calls** panel on the right shows the sign-in step, actual request and redacted response.

### Classification

1. Choose **Classification**, enter `Computer` in **Function** and click **Search**.
2. Keep the first filter, enter `Windows` in **Operating System** and `VMware` in **Vendor and Model**, then search again. Pick a suggestion or type a keyword or classification path. Enter at least one filter. Matching is case-sensitive and hosts must satisfy all supplied filters.
3. Compare the parameters in `GET /api/hosts`. Function maps to `prim_classification`, Operating System to `os_classification`, and Vendor and Model to `vendor_classification`. The separate `vendor` field identifies the NIC vendor. If nothing matches, start with one known value and add the other filters individually.

### Policy

1. Opening **Policy** for the first time retrieves policies and rules through `GET /api/policies`. Type part of a name in **Find a policy**, then select a **Policy**. The page reuses the catalog. After a policy change, click **Refresh policies** and select again.
2. Leave **Rule** set to **All rules** and click **Search**. The request `GET /api/hosts?matchRuleId=…` uses the parent’s `policyId`. This also works for policies with no child rules.
3. Select a child rule and search again. Check that the parameter now uses its `ruleId`. Changing the parent resets the rule selection. The demo preserves the full ID, including any minus sign.

**Matches show which hosts currently meet the criteria.** To confirm isolation or other enforcement, check the Forescout Console action records and actual network access.

### Results and single-host details

- The count covers only the `hosts[]` returned by this request. An empty array displays “No matching hosts”. Click **Details** to query just that host. The demo prefers a valid IPv4 address, falls back to a MAC and offers no detail action if neither is usable. If the host’s MAC differs from the one in the list, repeat the search to refresh the results. Click **Back to results** to compare another host.
- If you already have an address, choose **Single host**, enter `192.168.1.100` or `02:00:00:AB:CD:EF` and click **Search**. The panel shows `GET /api/hosts/ip/{ip}` or `GET /api/hosts/mac/{mac}`.
- For a wired device, inspect the switch, port and VLAN under **Network access**. Compare them with `sw_port_desc` and `sw_port_vlan` in the JSON. For a host with SecureConnector data, compare **Running processes**, **Running services** and **Installed services**.
- Expand **All endpoint properties** and search for an application or `fsapi_`. Results depend on data collection and account permissions. Missing fields cannot establish that a host is offline, risk-free or missing an application.

## 3. Report a security event through DEX

Suppose an NDR system detects suspicious traffic. Choose a known Forescout host with an IPv4 address and check its identity and existing values in the Console. Use dedicated demo properties that you can safely clear. To demonstrate a policy response, prepare a policy scoped to that test host and risk level `HIGH`.

In the DEX plugin’s **CounterACT Web Service** configuration, create single-value string properties and set Account to the current DEX Account Name. Only the first property is required. You can run this scenario without a Property List.

| Property | Example Property Name | Example Property Tag | Sample event value |
|---|---|---|---|
| Risk level | Demo Risk Level | `Demo_Risk_Level` | `HIGH` |
| Threat type | Demo Threat Type | `Demo_Threat_Type` | `C2 Communication` |
| Event source | Demo Event Source | `Demo_Event_Source` | `NDR` |

1. Open **Security Events**. With Web API configured and no saved mapping, the page retrieves the field catalog. It saves the mapping automatically if all three standard tags match uniquely. For partial matches, review the choices and click **Confirm mapping**. Use **Reload properties** after adding fields. Without Web API, enter the Property Tag manually, omitting the internal `fsapi_` prefix.
2. Enter a verified test IPv4 address. For a MAC, Web API is required. Click **Locate host** and check the IP. The demo checks again before writing and stops if the address changes.
3. Click **Report risk** and verify the environment, target and XML preview. Click **Confirm report** to send one `POST /fsapi/niCore/Hosts` request updating one to three properties. Blank optional values are skipped. Check the HTTP status, `FSAPI_OK` and processed count.
4. Click **Query host properties** to read back each field’s `value` through Web API. Check the Console for policy matches and actions. With DEX alone, inspect the values in the Console.
5. Click **Clear risk**, review the scope and click **Confirm removal**. The demo sends one delete request per mapped property, including optional ones left blank during reporting. **Clearing does not restore previous values.** A failure stops the sequence. Read the properties again and verify the property and policy state in the Console.

## 4. Register a MAC before connection

1. Prepare a dedicated list and a test MAC that is absent from it. The device can be offline. Only DEX is required.
2. Open **MAC Registration → Register a device**, enter `02:00:00:AB:CD:EF` and select the target list. The demo supplies defaults if you leave the name, department and purpose blank.
3. **Register** immediately calls DEX Lists with `add_list_values`. Inspect the XML on the right, verify membership in Forescout and then connect the device to check local access policy behavior.
4. After the demo, open **Manage registrations**, verify the MAC and original list, click **Delete** and confirm. The demo sends `delete_list_values` to remove the member. The host remains in Forescout.

The management page shows local records for the current environment only. It cannot enumerate all remote members. A successful addition can also be a repeat write. **Remove only members you know the demo owns.**

## 5. Verify responses and finish

Expand a step under **API Calls**. Switch between **Request** and **Response**, or between **Pretty** and **Raw**. Raw content is still redacted. Query copy buttons provide only a masked path or summary. Check addresses, accounts, policies and host details visible on screen before projecting or taking screenshots.

| Symptom | What to check |
|---|---|
| HTTP 401 or 403 | Check credentials, source IP and permissions for the failed step |
| No matches, empty catalog or query failure | Check the filters, policy visibility or error response respectively. For timeouts, check connectivity and payload size. The Web API response limit is 8 MiB per request |
| HTTP 200 with a DEX error | Check `CODE`, `MESSAGE`, the target object and permissions |
| Write timeout or unknown result | Check properties or list membership in the Console before retrying. For MAC actions, check local status under Manage registrations. Leave uncertain results unknown |

The administration pages require no login. Local SQLite passwords use reversible obfuscation. Use a trusted environment. The demo automatically trusts a self-signed server certificate on first contact and remembers it for the current run. Verify the address first and check certificate changes with the administrator. Never distribute a used installation, database or private key.

Clean up demo list entries and risk properties before finishing. Old databases are not migrated automatically. Use a fresh directory and configure the connection again when upgrading. To reset, stop the service and remove `fsc_web_demo/data/demo.sqlite3` and its companion files only if all local records can be discarded. A local reset leaves remote writes in place.
