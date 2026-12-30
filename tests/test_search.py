"""分类和策略查询。用模拟 HTTPS 回执核对本地路由、实际请求和复制内容。"""
import json
from unittest.mock import patch
from urllib.parse import parse_qsl, urlencode, urlsplit

from fsc_web_demo import forescout, security, storage
from test_forescout import MAC, TOKEN, check_safe, reply, transport
from test_host_query import API, HEADERS, IP, host_reply, query, web_only
from test_server import database, post, saved_dex


FILTERS = dict(prim_classification="Computer", os_classification="Windows", vendor_classification="VMware")


def search(mode, form=None, expected=200, lang="en"):
    return post(API + "/" + mode, urlencode(form or {}).encode(), expected, Cookie="fsc_lang=" + lang, **HEADERS)


def payload(**obj):
    return reply(json.dumps(obj).encode())


def check_copy(call, path, **counts):
    shared = forescout.share_call(call)
    assert shared["path"] == path
    assert call["copy_request"] == shared["request"] == "GET " + path
    assert call["copy_response"] == shared["response"]
    assert json.loads(shared["response"]) == dict(path=path, **counts)


def test_classification_filters_and_encoding():
    cases = [dict(prim_classification=" Computer ", os_classification=" "),
             dict(os_classification="windows", vendor_classification="A & B/仪器 + 100%#"),
             FILTERS]
    with database():
        web_only()
        for form in cases:
            expected = {key: value.strip() for key, value in form.items() if value.strip()}
            for lang in ("en", "zh-CN"):
                with transport(reply(TOKEN), payload(hosts=[])) as send:
                    result = search("classification", form, lang=lang)
                    assert result["success"] and result["data"]["hosts"] == []
                    login, get = send.call_args_list
                    assert login.args[1:3] == ("POST", "/api/login")
                    assert get.args[1] == "GET" and get.args[3]["Authorization"] == TOKEN.decode()
                    path = urlsplit(get.args[2])
                    assert path.path == "/api/hosts" and not path.fragment
                    assert sorted(parse_qsl(path.query, keep_blank_values=True)) == sorted(expected.items())
                    call = result["api_calls"][-1]
                    assert call["path"] == get.args[2]
                    check_copy(call, "/api/hosts?" + "&".join(k + "=***" for k in expected), host_count=0)


def test_classification_invalid_requests_never_query_all_hosts():
    with database(), transport() as send:
        saved_dex()
        assert "Web API" in search("classification", FILTERS, 400)["message"]
        send.assert_not_called()
    with database(), transport() as send:
        web_only()
        for form in ({}, dict.fromkeys(FILTERS, "  "), dict(FILTERS, vendor="Other"),
                     dict(FILTERS, matchRuleId="123"), dict(fields="ip")):
            search("classification", form, 400)
        send.assert_not_called()


def test_host_list_address_choice_redaction_and_on_demand_detail():
    link = {"href": "https://other.invalid/api/hosts"}
    hosts = [dict(ip=IP, mac=MAC, links=[link]), dict(ip=IP), dict(mac="02:00:00:AB:CD:EF"),
             dict(ip="127.0.0.1", mac=MAC), {}, dict(ip="bad", mac="ffffffffffff")]
    with database(), transport(reply(TOKEN), payload(hosts=hosts, links=[link], token=TOKEN.decode()),
                               reply(TOKEN), host_reply(mac=MAC)) as send:
        web_only()
        with storage.connection() as db:
            before = list(db.iterdump())
        result = search("classification", dict(os_classification="Windows"))
        check_safe(result)
        assert result["success"] and send.call_count == 2
        assert "other.invalid" not in str(result)
        rows = result["data"]["hosts"]
        assert [row["address"] for row in rows] == [IP, IP, MAC, MAC, "", ""]
        call = result["api_calls"][-1]
        assert len(json.loads(call["response"])["hosts"]) == len(hosts)
        check_copy(call, "/api/hosts?os_classification=***", host_count=len(hosts))
        assert query(rows[2]["address"])["success"] and send.call_count == 4
        assert send.call_args.args[2] == "/api/hosts/mac/" + MAC
        with storage.connection() as db:
            assert list(db.iterdump()) == before


def test_host_list_errors_are_not_empty_matches():
    with database():
        web_only()
        for failure in (payload(), payload(hosts={}), payload(hosts=[None]), reply(b"invalid"),
                        reply(b"private", 403), reply(b"private", None, error="timeout"),
                        reply(b"private", too_large=True)):
            with transport(reply(TOKEN), failure):
                result = search("classification", FILTERS)
                assert not result["success"] and not result["data"] and result["message"]
                assert "private" not in str(result)
        with transport(reply(b"private", 401)) as send:
            assert not search("classification", FILTERS)["success"]
            send.assert_called_once()


def test_environment_change_discards_search_results():
    def respond(server, method, *args):
        if method == "POST":
            return reply(TOKEN)
        with storage.connection(write=True) as db:
            storage.save_environment(db, dict(id=1, version=2))
        return payload(hosts=[dict(ip=IP)])

    with database(), patch.object(security, "https_request", side_effect=respond):
        web_only()
        result = search("classification", FILTERS, 409)
        assert IP not in str(result) and not result["api_calls"] and not result["data"]


def test_policies_preserve_large_ids_in_selection_display_and_host_queries():
    parent, child = 9223372036854775807, -9007199254740993
    links = [dict(href="https://other.invalid/policy")]
    rule = dict(name="Rule & 子规则", ruleId=child, links=links)
    policies = [dict(name="Parent <A>", policyId=parent, rules=[rule], links=links),
                dict(name="No rules", policyId=-14, rules=[])]
    with database():
        web_only()
        for lang in ("en", "zh-CN"):
            with transport(reply(TOKEN), payload(policies=policies, links=links)) as send:
                result = search("policies", lang=lang)
                check_safe(result)
                assert result["success"] and "other.invalid" not in str(result)
                assert [c.args[1:3] for c in send.call_args_list] == [("POST", "/api/login"), ("GET", "/api/policies")]
                group, leaf = result["data"]["policies"]
                assert group == dict(id=str(parent), name="Parent <A>", rules=[dict(id=str(child), name=rule["name"])])
                assert leaf == dict(id="-14", name="No rules", rules=[])
                call = result["api_calls"][-1]
                for key in ("response", "pretty_response"):
                    shown = json.loads(call[key])["policies"][0]
                    assert str(shown["policyId"]) == str(parent)
                    assert str(shown["rules"][0]["ruleId"]) == str(child)
                check_copy(call, "/api/policies", policy_count=2)
            for item, hosts in ((group, [dict(ip=IP)]), (group["rules"][0], []), (leaf, [dict(mac=MAC)])):
                with transport(reply(TOKEN), payload(hosts=hosts)) as send:
                    matched = search("policy", {"matchRuleId": item["id"]}, lang=lang)
                    assert matched["success"] and len(matched["data"]["hosts"]) == len(hosts)
                    expected = "/api/hosts?matchRuleId=" + item["id"]
                    assert send.call_count == 2 and send.call_args.args[1:3] == ("GET", expected)
                    call = matched["api_calls"][-1]
                    assert call["path"] == expected
                    check_copy(call, "/api/hosts?matchRuleId=***", host_count=len(hosts))


def test_policy_labels_keep_basic_names_but_hide_credentials_and_private_urls():
    labels = ["Basic Linux", "Basic Authentication Policy", "Password Policy"]
    url = "https://reader:mock-value@docs.invalid/page"
    private = ["Basic Zm9vOmJhcg==", "Basic+Zm9vOmJhcg%3D%3D", "Authorization: Basic FAKE",
               "Bearer abc.def.ghi", url, "token=mock-value"]
    rules = [dict(name=name, ruleId=n) for n, name in enumerate(labels + private)]
    policy = dict(name="Basic Windows", policyId=42, description="See " + url, rules=rules)
    with database(), transport(reply(TOKEN), payload(policies=[policy])):
        web_only()
        result = search("policies")
        group, = result["data"]["policies"]
        assert group["name"] == policy["name"]
        assert [rule["name"] for rule in group["rules"][:len(labels)]] == labels
        for value in private + ["mock-value"]:
            assert value not in str(result)


def test_empty_policy_directory_and_failed_refresh():
    with database():
        web_only()
        with transport(reply(TOKEN), payload(policies=[])):
            result = search("policies")
            assert result["success"] and result["data"]["policies"] == []
        for failure in (reply(b"private", 403), payload(policies={}),
                        payload(policies=[dict(policyId=1.5, name="bad", rules=[])]),
                        payload(policies=[dict(policyId=1, name="bad", rules=[dict(name="missing ID")])])):
            with transport(reply(TOKEN), failure):
                result = search("policies")
                assert not result["success"] and not result["data"] and "private" not in str(result)


def test_policy_query_requires_one_signed_decimal_id():
    with database(), transport() as send:
        web_only()
        for value in ("", "1e3", "1.0", "+8", "1,2", "1&fields=ip", "123４", str(2**63), str(-2**63 - 1)):
            search("policy", dict(matchRuleId=value), 400)
        search("policy", {}, 400)
        search("policy", dict(matchRuleId="123", os_classification="Windows"), 400)
        search("policies", dict(matchRuleId="123"), 400)
        send.assert_not_called()
