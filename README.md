# Forescout Web API Demo

**v1.5.0** · English | [简体中文](README.zh-CN.md) · [Releases](https://github.com/Heracs/forescout_webapi_demo/releases)

How can an IP address management (IPAM) system sync several new office subnets with Forescout at once? In **Network Segments**, use one PUT to create the demo node with its subnets and a second PUT to clean up. Compare the tree on the left with the Admin API requests and redacted responses on the right. **Confirmed changes affect the connected server.**

## Start locally

For a new installation, extract the full package into a writable folder. From the directory containing `fsc_web_demo`, run the following command with Python 3.9 or newer and SQLite support. Python 3.14 is recommended. No package installation or front-end build is required.

```bash
python3 -m fsc_web_demo
```

On Windows use `py -3 -m fsc_web_demo`. Open [Setup](http://127.0.0.1:8000/setup). Add `--port 8080` if needed and use that port in your browser. Stop with Ctrl+C.

**Upgrading** · Check the [upgrade steps](docs/operation-manual.md#upgrading) first, especially for an older single-environment installation. Stop the server and back up the entire `data/` folder. Extract the package ending in `-update.zip`. Copy `__main__.py` and everything alongside it into the existing `fsc_web_demo/` folder, overwriting matching files. Keep `data/` in place. Restart from the original project root to reuse saved connections. If using the full package, merge folders. Replacing the whole folder can delete the database.

The language selector is next to the environment name. English is the default. A top browser preference of `zh-CN` or `zh-Hans-CN` selects Simplified Chinese. A manual selection is remembered. Switching languages refreshes the page and clears unsaved inputs and results.

## First demo · read-only

1. In **Setup**, enter an environment name, Forescout server and Web API credentials. Select **Save and activate**, then **Test Web API**. Host and policy access depend on account permissions. DEX and Admin API are optional.
2. Open [Host Query](http://127.0.0.1:8000/demo/host-query) → **Classification**. Enter `Computer` under **Function** and select **Search**. Add `Windows` and `VMware` to narrow the results. Try values present in your environment. Case matters.
3. Select **Details** on one row. Compare the IP or MAC with the returned host, then inspect identity, switch port or risk data where available. Use **Back to results** to return without another search.
4. Open **Policy**, choose a policy and search with **All rules**. Select a child rule and search again. Compare the two requests and the current matches. Check actual enforcement separately in Forescout.

## Optional write demos

| Scenario | Preparation and effect |
|---|---|
| [Network Segments](http://127.0.0.1:8000/demo/network-segments) | Save an Admin API account and select **Test Admin API**. Enter one unused IPv4 CIDR per line. Create `Demo-IPAM` with these subnets or add them to an existing demo node. Select multiple ranges to delete together. Creation and cleanup submit the **full tree**. Avoid concurrent edits and [observe the write interval](docs/operation-manual.md#5-assign-and-reclaim-office-subnets). |
| [Security Events](http://127.0.0.1:8000/demo/security-event) | Use dedicated DEX string properties on an identified test host. Preview XML, report risk, read back with Web API and clear mapped values individually with one confirmation. |
| [MAC Registration](http://127.0.0.1:8000/demo/mac-list/request) | Prepare a dedicated DEX Property List such as `Demo-Employee`. Register an offline device directly, then remove the demo member under **Manage registrations**. |

**Use a trusted lab.** Test DEX attempts temporary writes to four demo lists after authentication. Writes may trigger policies. Clearing risk removes every mapped value and does not restore previous values. The local interface has no login. Passwords are reversibly obfuscated and a self-signed server certificate is trusted on first use. Keep the data directory private and review screenshots before sharing.

[API integration guide](docs/api-guide.md) · [Operations manual](docs/operation-manual.md) · [Architecture](docs/architecture.md) · [MIT license](LICENSE)
