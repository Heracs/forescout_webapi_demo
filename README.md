# Forescout Web API Demo

**v1.4.0** · English | [简体中文](README.zh-CN.md) · [Releases](https://github.com/Heracs/forescout_webapi_demo/releases)

Which endpoints run Windows? Which hosts match a particular policy? What can an analyst learn from a single IP address? Try a query on the left and follow the actual Web API requests and redacted responses on the right. Use a dedicated lab to demonstrate how a third-party system can also update risk properties or an access list.

## Start locally

Unpack into a new writable folder. From the directory containing `fsc_web_demo`, run the following command with Python 3.9 or newer and SQLite support. Python 3.14 is recommended. No package installation or front-end build is required.

```bash
python3 -m fsc_web_demo
```

On Windows use `py -3 -m fsc_web_demo`. Open [Setup](http://127.0.0.1:8000/setup). Add `--port 8080` if needed and use that port in your browser. Stop with Ctrl+C. For an upgrade, keep your old folder and configure a fresh connection.

The language selector is next to the environment name. English is the default. A top browser preference of `zh-CN` or `zh-Hans-CN` selects Simplified Chinese. A manual selection is remembered. Switching languages refreshes the page and clears unsaved inputs and results.

## First demo · read-only

1. In **Setup**, enter an environment name, Forescout server and Web API credentials. Select **Save and activate**, then **Test Web API**. Host and policy access depend on account permissions. DEX is optional.
2. Open [Host Query](http://127.0.0.1:8000/demo/host-query) → **Classification**. Enter `Computer` under **Function** and select **Search**. Add `Windows` and `VMware` to narrow the results. Try values present in your environment. Case matters.
3. Select **Details** on one row. Compare the IP or MAC with the returned host, then inspect identity, switch port or risk data where available. Use **Back to results** to return without another search.
4. Open **Policy**, choose a policy and search with **All rules**. Select a child rule and search again. Compare the two requests and the current matches. Check actual enforcement separately in Forescout.

## Two optional write demos

| Scenario | Preparation and effect |
|---|---|
| [Security Events](http://127.0.0.1:8000/demo/security-event) | Use dedicated DEX string properties on an identified test host. Preview XML, report risk, read back with Web API and clear mapped values individually with one confirmation. |
| [MAC Registration](http://127.0.0.1:8000/demo/mac-list/request) | Prepare a dedicated DEX Property List such as `Demo-Employee`. Register an offline device directly, then remove the demo member under **Manage registrations**. |

**Use a trusted lab.** Test DEX attempts temporary writes to four demo lists after authentication. Writes may trigger policies. Clearing risk removes every mapped value and does not restore previous values. The local interface has no login. Passwords are reversibly obfuscated and a self-signed server certificate is trusted on first use. Keep the data directory private and review screenshots before sharing.

[API integration guide](docs/api-guide.md) · [Operations manual](docs/operation-manual.md) · [Architecture](docs/architecture.md) · [MIT license](LICENSE)
