"""默认在临时副本离线回归。仅 --live 使用独立测试配置，不访问业务库。"""
import argparse
from functools import wraps
import importlib
import os
import re
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest


MODULES = ("test_mac", "test_security", "test_server", "test_storage",
           "test_template", "test_forescout", "test_hosts", "test_events")
_blocked = []


def _deny_network(event, args):
    # Installed only in the disposable child, before importing any test.
    if event in ("socket.getaddrinfo", "socket.gethostbyname", "socket.gethostbyaddr",
                 "socket.getnameinfo", "socket.connect", "socket.sendto", "socket.sendmsg"):
        _blocked.append(event)
        raise AssertionError("Offline test blocked network access: " + event)


def _offline_case(test):
    @wraps(test)
    def checked():
        try:
            test()
        finally:
            # A client may catch the socket exception and return a normal error.
            if _blocked:
                event = _blocked[0]
                _blocked.clear()
                raise AssertionError("Unexpected offline network access: " + event)

    return unittest.FunctionTestCase(checked)


def _run_modules(result):
    # Run each module before the next one changes the test database path.
    for name in MODULES:
        module = importlib.import_module(name)
        cases = [_offline_case(fn) for key, fn in vars(module).items()
                 if key.startswith("test_") and callable(fn) and fn.__module__ == name]
        if not cases:
            raise RuntimeError("No tests found in " + name)
        unittest.TestSuite(cases).run(result)


def run_offline():
    sys.addaudithook(_deny_network)
    runner = unittest.TextTestRunner(stream=sys.stdout, verbosity=2, buffer=True)
    result = runner.run(_run_modules)
    failed = len(result.failures) + len(result.errors)
    skipped = len(result.skipped)
    passed = result.testsRun - failed - skipped
    print(f"Offline: passed={passed} failed={failed} skipped={skipped}")
    return 0 if result.wasSuccessful() else 1


def run_live(path):
    """只读本地测试文件。禁止打印配置值、响应正文、异常详情或设备标识。"""
    from fsc_web_demo import actions, forescout
    from fsc_web_demo.mac import normalize_mac

    env = {}
    try:
        lines = path.read_text(encoding="utf-8-sig").splitlines()
    except FileNotFoundError:
        lines = []
    except (OSError, UnicodeError):
        print("FAIL 无法读取实机测试配置。")
        return 1
    for line in lines:
        key, sep, value = line.partition("=")
        key = key.strip()
        if sep and key.startswith("FORESCOUT_"):
            env[key.removeprefix("FORESCOUT_")] = value if key.endswith("_PASSWORD") else value.strip()

    if not env.get("SERVER"):
        print("SKIP Web API / DEX 缺少 FORESCOUT_SERVER。未执行实机请求。")
        return 0
    try:
        server = actions.normalize_server(env["SERVER"])
    except actions.ActionError:
        print("FAIL FORESCOUT_SERVER 格式无效。")
        return 1
    configured_pin = env.get("CERT_SHA256", "")
    pin = configured_pin.replace(":", "").lower()
    if configured_pin and not re.fullmatch("[0-9a-f]{64}", pin):
        print("FAIL FORESCOUT_CERT_SHA256 格式无效。")
        return 1

    failed = False
    if env.get("WEBAPI_USERNAME") and env.get("WEBAPI_PASSWORD"):
        mac = env.get("TEST_MAC", "")
        if not mac:
            print("SKIP 终端查询，未提供 FORESCOUT_TEST_MAC。")
        else:
            try:
                mac = normalize_mac(mac)
            except ValueError:
                print("FAIL FORESCOUT_TEST_MAC 格式无效，已跳过查询。")
                failed, mac = True, ""
        web = forescout.test_webapi(server, env["WEBAPI_USERNAME"], env["WEBAPI_PASSWORD"], pin, mac=mac)
        print("PASS" if web["success"] else "FAIL", "Web API", web["message"])
        failed |= not web["success"]
        if mac and web["success"]:
            matched = web["data"]["lookup"]["success"]
            print("PASS" if matched else "FAIL", "终端查询")
            failed |= not matched
        elif mac:
            print("SKIP 终端查询，Web API 必测步骤未通过。")
    else:
        print("SKIP Web API 和终端查询，缺少 Web API 用户名或密码。")

    user, account = env.get("DEX_USERNAME", ""), env.get("DEX_ACCOUNT", "")
    # 兼容独立测试文件中的组合登录名，不从应用数据库补齐任何字段。
    if "@" in user:
        user, _, suffix = user.rpartition("@")
        if account and account != suffix:
            print("FAIL DEX 组合登录名与 FORESCOUT_DEX_ACCOUNT 不一致。")
            return 1
        account = suffix
    if account and user and env.get("DEX_PASSWORD"):
        dex = forescout.test_fsapi_auth(server, account, user, env["DEX_PASSWORD"], pin)
        print("PASS" if dex["success"] else "FAIL", dex["message"])
        failed |= not dex["success"]
    else:
        print("SKIP DEX，缺少 FORESCOUT_DEX_ACCOUNT、用户名或密码。")
    return int(failed)


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--live", action="store_true", help="使用独立配置验证 Web API 和 DEX 零目标认证")
    if parser.parse_args().live:
        root = Path(__file__).resolve().parents[1]
        sys.path.insert(0, str(root))
        return run_live(root / ".forescout-test.env")
    print("Live API tests: NOT RUN", flush=True)
    source = Path(__file__).resolve().parents[1]
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        for folder in ("fsc_web_demo", "tests"):
            (root / folder).mkdir()
        for path in (source / "fsc_web_demo").glob("*.py"):
            shutil.copyfile(path, root / "fsc_web_demo" / path.name)
        static = Path("fsc_web_demo", "static")
        (root / static).mkdir()
        for name in ("app.css", "app.js"):
            asset = static / name
            if not (source / asset).is_file():
                parser.error(f"缺少静态资源 {asset}")
            shutil.copyfile(source / asset, root / asset)
        for name in (*MODULES, "run_tests"):
            path = Path("tests", name + ".py")
            shutil.copyfile(source / path, root / path)

        env = {key: tmp for key in ("TMPDIR", "TEMP", "TMP", "HOME")}
        if "SystemRoot" in os.environ:
            env["SystemRoot"] = os.environ["SystemRoot"]
        command = ("import sys; sys.path.insert(0, 'tests'); "
                   "import run_tests; sys.exit(run_tests.run_offline())")
        return subprocess.run([sys.executable, "-IB", "-c", command],
                              cwd=root, env=env).returncode


if __name__ == "__main__":
    sys.exit(main())
