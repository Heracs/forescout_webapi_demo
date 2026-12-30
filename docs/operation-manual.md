# Forescout Web API Demo operations manual

v1.5.0 · [简体中文](operation-manual.zh-CN.md) · [Quick start](../README.md) · [API integration guide](api-guide.md)

For a first demo, start with **read-only Web API queries**. Find a group of devices, then inspect one host’s network location and security information. Add DEX when you want to show how an external system can send information back to Forescout.

| Customer question | Where to go | Effect on Forescout |
|---|---|---|
| Which devices share several characteristics? | Host Query → Classification | Read only |
| Which hosts match a policy or rule? | Host Query → Policy | Read only, no policy recheck |
| Which device generated an alert? | Host Query → Single host | Read only |
| How can an external alert inform a policy? | Security Events | Updates or clears host properties after confirmation |
| Can I register a device before it connects? | MAC Registration | Adds a list member on submission and removes it on confirmed deletion |
| Can IPAM keep office subnets in sync? | Network Segments | Browsing is read-only. Node changes submit the full tree. Range changes submit one leaf |

## 1. Start and configure the demo

For a new installation, extract the full package into a writable directory on a trusted demo machine. From the directory containing `fsc_web_demo`, run `python3 -m fsc_web_demo` or `py -3 -m fsc_web_demo` on Windows. Open [Setup](http://127.0.0.1:8000/setup). Only one instance can use a given data directory. Press `Ctrl+C` to stop it.

- English is the default. The demo opens in Simplified Chinese when the browser’s preferred language is `zh-CN` or `zh-Hans-CN`. The language selector sits to the right of the current environment. The browser remembers your choice. Switching reloads the page and clears unsaved input and displayed calls without replaying writes.
- To change the local port, add `--port 8080`. For local HTTPS, place a browser-trusted certificate chain matching the local address and its private key in `fsc_web_demo/ssl_cert/cert.pem` and `key.pem` respectively. Start with `--ssl` to use port `8443` by default. Outbound connections to Forescout always use HTTPS on port 443.
- Enable the relevant plugins in Forescout and allow the demo machine’s source IP. Enter a unique environment name and the server IPv4 address, such as `192.168.1.10`, or hostname without an API path. Replace the example addresses and names with your own test data.
- Enter at least one complete set of credentials and click **Save and activate**. Use **Save settings** when editing. Connection tests use the current form without saving it. For a different server, choose **New environment** and switch under **Manage environments**. Leave passwords blank to reuse them only when the server, account details and DEX Account Name are unchanged.

| Goal | Account and permissions | How to check |
|---|---|---|
| Read hosts, policies and properties | Web API username and password with appropriate read access | **Test Web API** signs in and retrieves the field catalog. Run a host and policy query to verify those permissions |
| Register MACs or report and clear risks | DEX Account Name, username and password with Lists or Hosts access and permissions on the target objects | **Test DEX** authenticates and then checks four lists. Verify Hosts writes separately using dedicated properties |
| Browse or update network segments | Dedicated Admin API username and password with segment read access and, for changes, update rights | **Test Admin API** signs in and counts nodes and ranges. It sends no PUT and cannot establish update rights |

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

## 5. Assign and reclaim office subnets

The demo plays the role of an IP address management (IPAM) system. **Creating or deleting a node submits the full network tree.** Use a dedicated lab and avoid concurrent edits. Every change starts with a preview. **Cancel** leaves the PUT unsent.

1. Save the Admin API account in **Setup**. Web API and DEX credentials are optional. Select **Test Admin API**, open [Network Segments](http://127.0.0.1:8000/demo/network-segments) and note the initial tree and ranges.
2. **First PUT, create and assign.** If `Demo-IPAM` is absent from the tree, enter one unused IPv4 CIDR per line, for example `10.0.0.0/26` and `10.0.0.64/26`. Select **Create demo node and add subnets**. Check that the preview adds only one child of `*root` with both subnets. Confirm and verify the full-tree readback.
3. **Second PUT, clean up.** Wait for the write interval, then select **Delete demo node and subnets**. Check that the preview removes only the newly created `Demo-IPAM` and its remaining subnets. Confirm, select **Refresh tree** and compare the result with the initial tree.

**Optional batch demo.** Run these steps before cleanup or on an existing leaf reserved for the demo. Each step sends one PUT for the `Demo-IPAM` leaf alone.

- If both `10.0.0.128/26` and `10.0.0.192/26` are unused, enter them on separate lines and select **Add subnets**. Review the preview and confirm. An invalid CIDR, duplicate or known overlap blocks the entire batch.
- After readback, check both new entries and select **Delete selected (2)**. Review the preview and confirm. Verify that the description and original ranges remain.

**When can I delete the node?** Use the same environment, server and Admin API username that created it. The current server process must have created the node and verified its latest contents. Saving unrelated settings or a DEX mapping preserves cleanup eligibility. After saving or switching environments, return to the original environment, refresh and preview again. For a pre-existing node, after a restart or after an external change to the node, reclaim only ranges you know the demo added.

**Wait between writes.** The [documented defaults](https://docs.forescout.com/modules-plugins/core-extensions/admin-api-plugin/admin-api-plugin/change-admin-api-command-request-rate-limits.htm) allow one segment read per second and one update per 300 seconds. Follow local limits for node and range changes. After HTTP 429, wait for the rate limit to reset. If the tree cannot be verified, node actions are unavailable. If a write times out or readback fails, check the Console and refresh the tree. The demo never retries the write automatically.

## 6. Verify responses and finish

Expand a step under **API Calls**. Switch between **Request** and **Response**, or between **Pretty** and **Raw**. Raw content is still redacted. Query copy buttons provide only a masked path or summary. Check network trees, addresses, accounts, policies and host details visible on screen before projecting or taking screenshots.

| Symptom | What to check |
|---|---|
| HTTP 401 or 403 | Check credentials, source IP and permissions for the failed step |
| No matches, empty catalog or query failure | Check the filters, policy visibility or error response respectively. For timeouts, check connectivity and payload size. The Web API response limit is 8 MiB per request |
| HTTP 200 with a DEX error | Check `CODE`, `MESSAGE`, the target object and permissions |
| Write timeout or unknown result | Check properties or list membership in the Console before retrying. For MAC actions, check local status under Manage registrations. Leave uncertain results unknown |

The administration pages require no login. Local SQLite passwords use reversible obfuscation. Use a trusted environment. The demo automatically trusts a self-signed server certificate on first contact and remembers it for the current run. Verify the address first and check certificate changes with the administrator. Never distribute a used installation, database or private key.

Remove demo ranges, list entries and risk properties before finishing. To reset, stop the service and remove the active `data/demo.sqlite3` file and its companion files only if all local records can be discarded. A local reset leaves remote writes in place.

## Upgrading

**Before upgrading an early three-table installation**, use the old version to remove any demo MAC registrations still active on Forescout. The new version archives these records and logs, so you cannot revoke them from the new management page. If DEX is configured, check that its saved username includes the account in the form `user@account`. A missing account stops conversion.

1. Stop the old server with Ctrl+C. Back up the entire `data/` folder, including any `-wal` and `-shm` files. Keep the original files together in place.
2. Extract the update package. Copy the contents at the level containing `__main__.py`, `static/` and `locales/` into the existing `fsc_web_demo/` folder. Overwrite matching files. The update contains no database. If upgrading from the full package, merge folders. In Finder, replacing the entire `fsc_web_demo/` folder can erase your data.
3. Run `python3 -m fsc_web_demo` from the original project root and refresh Setup. Check the active environment, server and account names. Leave passwords blank to reuse stored credentials. A service with no saved credentials still needs initial setup.

The demo uses `fsc_web_demo/data/demo.sqlite3` by default, even if both databases exist. It checks `data/demo.sqlite3` in the project root only when the default database and its companion files are absent. Both paths work without `README.md`. The database stays in place.

Startup stops if the selected data directory, lock file, database or companion files are symbolic links, or if companion files exist without the database. Check the directory and restore the complete backup if needed. Keep the backup private.

On first startup with a recognized three-table database containing saved connections, the demo converts the settings in place and selects an environment named `Forescout`. To revert to an older database format, restore the matching backup along with the old program.
