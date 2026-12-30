"""只用合成 OAuth 和网络树响应验证 Admin API 读写。"""
import json
from unittest.mock import patch
from urllib.parse import parse_qs, quote

from fsc_web_demo import config, forescout
from test_forescout import PASSWORD, PIN, SERVER, USER, WEB, check_safe, reply, transport

TOKEN_PATH = "/fsum/oauth2.0/token"
SEGMENTS = "/adminapi/segments"
ACCESS = "opaque-admin.value+1/2=="
LOGIN = reply(json.dumps(dict(access_token=ACCESS, refresh_token="private-refresh")).encode())


def tree_reply(node):
    return reply(json.dumps(dict(node=node, traceId="private-trace")).encode())


def test_admin_oauth_and_read_only_tree():
    root = dict(name="Network Segments", nodes=[
        dict(name="Office", ranges=["192.168.1.0/24", "192.168.2.1-192.168.2.20"],
             description="办公区", nodes=[dict(name="Floor 1", ranges=["fd00::/8"])]),
        dict(name="Demo-IPAM", ranges=[], nodes=[]),
    ])
    with transport(LOGIN, tree_reply(root)) as send:
        result = forescout.admin_segments(*WEB, PIN)
    login, read = [item.args for item in send.call_args_list]
    assert login[:4] == (SERVER, "POST", TOKEN_PATH, {"Content-Type": "application/x-www-form-urlencoded"})
    assert parse_qs(login[4].decode()) == dict(grant_type=["password"], client_id=["fs-oauth-client"],
                                               username=[USER], password=[PASSWORD])
    assert login[5:] == (config.LOGIN_TIMEOUT, PIN)
    assert read == (SERVER, "GET", SEGMENTS, {"Accept": "application/json", "Authorization": "Bearer " + ACCESS},
                    None, config.QUERY_TIMEOUT, PIN)
    check_safe(result)
    assert result["success"]
    data = result["data"]
    assert (data["node_count"], data["range_count"]) == (4, 3)
    auth, tree = result["api_calls"]
    assert json.loads(tree["response"]) == {"node": root}
    root.update(ranges=[])
    root["nodes"][0]["nodes"][0]["nodes"] = []
    assert data["node"] == root
    assert json.loads(auth["response"]) == {"access_token": "********"}
    assert tree["copy_request"] == "GET " + SEGMENTS
    assert json.loads(tree["copy_response"]) == dict(path=SEGMENTS, node_count=4, range_count=3)
    for call in (auth, tree):
        shared = forescout.share_call(call)
        assert forescout.share_call(shared) == shared
        assert "Demo-IPAM" not in str(shared) and "192.168" not in str(shared)


def test_admin_preview_and_credentials_do_not_leak():
    with transport() as send:
        preview = forescout.preview("adminapi")
        send.assert_not_called()
    first, second = preview["api_calls"]
    assert first["path"] == TOKEN_PATH and second["path"] == SEGMENTS
    assert all(not c["sent"] and c["outcome"] == "preview" for c in (first, second))
    node = dict(name="Demo-IPAM", unexpected="private-data", description=quote(PASSWORD),
                nodes=[dict(name=USER), dict(name=ACCESS),
                       dict(name="Lab", description="https://guest:private-value@example.invalid")])
    with transport(LOGIN, tree_reply(node)):
        result = forescout.admin_segments(*WEB)
    assert result["success"]
    check_safe(result)
    assert first["request"] == result["api_calls"][0]["request"]
    for secret in (ACCESS, quote(PASSWORD), "private-", "unexpected"):
        assert secret not in str(result)


def test_admin_short_username_and_empty_leaf():
    leaf = dict(name="Demo-IPAM", nodes=None, ranges=None, description="Demo")
    with transport(LOGIN, tree_reply(leaf)):
        result = forescout.admin_segments(SERVER, "Demo", PASSWORD)
    data = result["data"]
    node = data["node"]
    assert (data["node_count"], data["range_count"]) == (1, 0)
    assert node["name"] == "Demo-IPAM" and node["description"] != "Demo"
    assert node["nodes"] == [] and node["ranges"] == []
    shown = json.loads(result["api_calls"][-1]["response"])["node"]
    assert shown == dict(leaf, description=node["description"])


def test_admin_rejects_bad_login_before_tree_request():
    for response in (reply(b"private-data", 401), reply(b"not JSON"), reply(b"{}"),
                     reply(b'{"access_token":123}'), reply(b'{"access_token":"a\\r\\nb"}'),
                     reply(b'{"access_token":"a","access_token":"b"}')):
        with transport(response) as send:
            result = forescout.admin_segments(*WEB)
        send.assert_called_once()
        assert not result["success"] and not result["data"] and "private-data" not in str(result)
        assert not result["api_calls"][0]["response"]


def test_admin_denial_timeout_size_and_invalid_tree():
    for response in (reply(b"private-data", 403), reply(b"", None, error="timeout"),
                     reply(b"private-data", too_large=True), reply(b"{}"), tree_reply({}),
                     tree_reply(dict(name="N", nodes={})), tree_reply(dict(name="N", nodes=[None])),
                     tree_reply(dict(name="N", ranges=[1])), tree_reply(dict(name="N", ranges="bad")),
                     tree_reply(dict(name="N", description=["bad"]))):
        with transport(LOGIN, response) as send:
            result = forescout.admin_segments(*WEB)
        assert send.call_count == 2 and not result["success"] and not result["data"]
        login, tree = result["api_calls"]
        assert login["outcome"] == "success" and tree["outcome"] == "failed"
        assert not tree["response"] and not tree["copy_response"]
        assert ACCESS not in str(result) and "private-" not in str(result)


LEAF = dict(name="Demo-IPAM", description="Office", nodes=[], ranges=[])
CIDR = "10.0.0.0/24"
SPAN = "10.0.0.0-10.0.0.255"
UPDATED = reply(b'{"traceId":"private-trace","warnings":["private-warning"]}')


def change(leaf=LEAF, *responses, operation="add", value=CIDR, revision="", root=None, subtree=None, scope=""):
    root = root or dict(name="Root", nodes=[leaf])
    with transport(LOGIN, tree_reply(root), tree_reply(subtree or leaf), *responses) as send, patch("time.sleep") as wait:
        result = forescout.admin_segments(*WEB, PIN, operation=operation, value=value, revision=revision, scope=scope)
        methods = [call.args[1] for call in send.call_args_list]
        assert methods.count("PUT") <= 1
        if not revision or not responses:
            assert "PUT" not in methods
        assert wait.call_count == max(0, methods.count("GET") - 1)
        assert all(call.args == (1,) for call in wait.call_args_list)
        assert "private-" not in str(result) and ACCESS not in str(result)
        return result


def test_segment_unsafe_targets_remain_read_only():
    for root in (dict(name="Root"), LEAF, dict(name="Root", nodes=[LEAF, LEAF]),
                 dict(name="Root", nodes=[dict(LEAF, nodes=[dict(name="Other")])]),
                 dict(name="Root", nodes=[dict(LEAF, description=ACCESS)]),
                 dict(name="Root", nodes=[dict(LEAF, extra="private-field")])):
        with transport(LOGIN, tree_reply(root)):
            data = forescout.admin_segments(*WEB)["data"]
        assert not data["editable"] and data["edit_message"]
        assert not change(root=root, revision="a" * 64)["success"]


def test_segment_conflict_and_invalid_input_do_not_write():
    for invalid in ("10.0.0.1/24", "10.0.0.0/33", "10.0.0.1", SPAN, "fd00::/8", "10.0.0.0/255.255.255.0"):
        assert not change(value=invalid)["api_calls"]
    assert not change(operation="replace")["success"]
    for existing in (CIDR, SPAN, "10.0.0.5", "10.0.0.0/23", "10.0.0.240 - 10.0.1.10"):
        root = dict(name="Root", nodes=[LEAF, dict(name="X", ranges=[existing])])
        assert not change(root=root)["success"]
    assert not change(operation="delete")["success"]
    assert not change(dict(LEAF, ranges=[CIDR, SPAN]), operation="delete")["success"]


def test_segment_preview_cannot_be_redirected_or_applied_to_changed_data():
    rev = change()["data"]["revision"]
    assert not change(revision=rev, value="10.0.2.0/24")["success"]
    assert not change(revision=rev, root=dict(name="Moved", nodes=[LEAF]))["success"]
    for altered in (dict(LEAF, ranges=["192.168.1.0/24"]), dict(LEAF, description="Changed")):
        assert not change(altered, revision=rev)["success"]
        assert not change(subtree=altered, revision=rev)["success"]
    assert not change(subtree=dict(name="Demo-IPAM"))["success"]
    assert not change(subtree=dict(LEAF, name="Elsewhere"))["success"]


def test_segment_readback_allows_equivalent_ranges_preserves_description_and_filters_metadata():
    before = dict(LEAF, ranges=["fd00::/8", "192.168.1.0/24"])
    assert not change(before, subtree=dict(before, extra="private-field"))["success"]
    preview = change(before)
    put = preview["api_calls"][-1]
    assert json.loads(put["request"]) == dict(LEAF, ranges=before["ranges"] + [CIDR])
    assert put["copy_request"] == "PUT " + SEGMENTS and not put["sent"]
    after = dict(LEAF, ranges=[SPAN, "192.168.1.0-192.168.1.255", "fd00::/8"])
    result = change(before, UPDATED, tree_reply(after), revision=preview["data"]["revision"])
    check_safe(result)
    assert result["success"] and result["data"]["value"] == SPAN
    assert result["data"]["range_count"] == 3 and result["data"]["node"]["nodes"] == [after]
    assert json.loads(result["api_calls"][-2]["response"]) == {"warning_count": 1}
    for call in result["api_calls"]:
        shared = forescout.share_call(call)
        assert forescout.share_call(shared) == shared
        assert not any(s in str(shared) for s in ("Office", CIDR, SPAN, "192.168", "fd00"))


def test_segment_clear_last_range_and_nullable_lists():
    empty = dict(LEAF, ranges=None, nodes=None)
    assert change(empty)["success"]
    leaf = dict(LEAF, ranges=[CIDR])
    preview = change(leaf, operation="delete")
    assert json.loads(preview["api_calls"][-1]["request"]) == LEAF
    result = change(leaf, UPDATED, tree_reply(empty), operation="delete", revision=preview["data"]["revision"])
    assert result["success"] and result["data"]["node"]["nodes"] == [LEAF]


EMPTY = {"name": "Demo-IPAM"}
ROOT = {"name": "*root", "description": "原有网络", "nodes": [
    {"name": "Lab", "nodes": [{"name": "Office", "ranges": ["192.168.1.0/24", "fd00::/8"]}]},
    {"name": "Empty"}]}
EXISTING_EMPTY = dict(ROOT, nodes=ROOT["nodes"] + [EMPTY])
CREATED = dict(ROOT, nodes=ROOT["nodes"] + [dict(EMPTY, ranges=[SPAN])])


def node_change(root, operation, revision="", *responses, value=None, scope="", credentials=WEB):
    if value is None:
        value = CIDR if operation == "create" else ""
    with transport(LOGIN, tree_reply(root), *responses) as send, patch("time.sleep"):
        result = forescout.admin_segments(*credentials, PIN, operation=operation, revision=revision,
                                          value=value, scope=scope)
    methods = [c.args[1] for c in send.call_args_list]
    if not methods:
        assert not responses and not result["success"] and not result["api_calls"]
        return result
    assert methods == ["POST", "GET"] + (["PUT", "GET"][:len(responses)])
    assert all(c.args[2] == SEGMENTS for c in send.call_args_list[1:])
    if responses:
        put = send.call_args_list[2].args
        assert put[4] == result["api_calls"][2]["request"].encode()
        assert put[3]["Authorization"] == "Bearer " + ACCESS
    assert ACCESS not in str(result) and "private-" not in str(result)
    return result


def test_segment_similar_server_ip_allows_verified_create_and_cleanup():
    options = dict(credentials=("192.168.1.1", USER, PASSWORD), scope=(7, 1))
    root = dict(name="*root", nodes=[dict(name="Office", ranges=["192.168.1.100"])])
    cidr, span = "192.168.1.128/25", "192.168.1.128-192.168.1.255"
    created = dict(root, nodes=root["nodes"] + [dict(EMPTY, ranges=[span])])
    rev = node_change(root, "create", value=cidr, **options)["data"]["revision"]
    result = node_change(root, "create", rev, UPDATED, tree_reply(created), value=cidr, **options)
    assert result["success"] and result["data"]["can_remove"] and result["data"]["values"] == [span]
    assert all("192.168." not in str(forescout.share_call(call)) for call in result["api_calls"])
    rev = node_change(created, "remove", **options)["data"]["revision"]
    result = node_change(created, "remove", rev, UPDATED, tree_reply(root), **options)
    assert result["success"] and result["data"]["can_create"]
    assert json.loads(result["api_calls"][-1]["response"]) == {"node": root}


def test_segment_exact_server_ip_stays_masked_and_rejects_unsafe_write():
    server = "192.168.1.1"
    credentials = (server, USER, PASSWORD)
    encoded = server.replace(".", "%2E")
    root = dict(name="*root", nodes=[])
    tree = dict(root, description=encoded, ranges=[server + "/32", "192.168.1.0-" + server])
    result = node_change(tree, "", credentials=credentials)
    assert result["success"] and not result["data"]["can_create"]
    assert server not in str(result) and encoded not in str(result)
    for value in (server + "/32", "192.168.1.0/31"):
        result = node_change(root, "create", value=value, credentials=credentials)
        assert not result["success"] and server not in str(result)
        assert all(call["method"] != "PUT" for call in result["api_calls"])


def test_segment_node_lifecycle_preserves_original_raw_fields_and_order():
    start = node_change(ROOT, "")["data"]
    assert start["can_create"] and not start["can_remove"] and not start["editable"]
    for op, before, expected, actual in (
            ("create", ROOT, dict(ROOT, nodes=ROOT["nodes"] + [dict(EMPTY, nodes=[], ranges=[CIDR])]), CREATED),
            ("remove", CREATED, ROOT, ROOT)):
        preview = node_change(before, op)
        put = preview["api_calls"][-1]
        assert put["outcome"] == "preview" and not put["sent"]
        assert put["copy_request"] == "PUT " + SEGMENTS
        assert json.loads(put["request"]) == expected
        assert preview["success"] and preview["data"]["value"] == (CIDR if op == "create" else "")
        result = node_change(before, op, preview["data"]["revision"], UPDATED, tree_reply(actual))
        check_safe(result)
        assert result["success"] and result["api_calls"][2]["request"] == put["request"]
        data = result["data"]
        assert data["value"] == SPAN and data["range_count"] == (3 if op == "create" else 2)
        assert data["can_create"] == (op == "remove")
        assert data["can_remove"] == data["editable"] == (op == "create")
        for call in result["api_calls"]:
            shared = forescout.share_call(call)
            assert not any(v in str(shared) for v in ("原有网络", "Office", "192.168.1", "fd00"))


def test_segment_real_name_only_leaf_can_add_and_remove_last_range():
    filled = dict(EMPTY, ranges=[SPAN])
    preview = change(EMPTY, root=EXISTING_EMPTY)
    assert json.loads(preview["api_calls"][1]["response"])["node"] == EXISTING_EMPTY
    assert json.loads(preview["api_calls"][2]["response"]) == {"node": EMPTY}
    result = change(EMPTY, UPDATED, tree_reply(filled), root=EXISTING_EMPTY, revision=preview["data"]["revision"])
    assert result["success"] and not result["data"]["can_remove"] and result["data"]["value"] == SPAN
    params = dict(root=dict(ROOT, nodes=ROOT["nodes"] + [filled]), operation="delete", value=SPAN)
    preview = change(filled, **params)
    result = change(filled, UPDATED, tree_reply(EMPTY), revision=preview["data"]["revision"], **params)
    assert result["success"] and not result["data"]["can_remove"] and result["data"]["range_count"] == 2
    assert json.loads(result["api_calls"][-1]["response"]) == {"node": EMPTY}
    assert result["data"]["node"]["nodes"][-1] == dict(EMPTY, nodes=[], ranges=[])


def test_segment_whole_tree_refuses_unrecognized_or_masked_input():
    for root in (dict(name="*root"), dict(ROOT, name="Lab"), dict(ROOT, nodes=None),
                 dict(ROOT, unknown="private-field"), dict(ROOT, nodes=[dict(name="A", ranges=None)]),
                 dict(ROOT, nodes=[dict(name="A"), dict(name="a ")]),
                 dict(ROOT, nodes=[dict(name="A", description=ACCESS)]),
                 dict(ROOT, nodes=[dict(name="A", nodes=[dict(name="B", extra="private-value")])])):
        assert not node_change(root, "")["data"]["can_create"]
        assert not node_change(root, "create")["success"]
    with transport() as send:
        assert not forescout.admin_segments(*WEB, operation="remove", value=CIDR)["success"]
        send.assert_not_called()


def test_segment_never_removes_preexisting_node():
    for children in ([EMPTY], [EMPTY, EMPTY], [dict(name="Lab", nodes=[EMPTY])], [dict(name="demo-ipam")],
                     [dict(EMPTY, ranges=[CIDR])], [dict(EMPTY, nodes=[dict(name="Office")])],
                     [dict(EMPTY, description="Keep")], [dict(EMPTY, extra="private-value")]):
        root = dict(ROOT, nodes=children)
        data = node_change(root, "")["data"]
        assert not data["can_create"] and not data["can_remove"]
        for op in ("create", "remove"):
            assert not node_change(root, op)["success"]


def test_segment_whole_tree_changes_cancel_write_or_fail_readback():
    for op, before, after in (("create", ROOT, CREATED), ("remove", CREATED, ROOT)):
        def preview_revision():
            if op == "remove":
                rev = node_change(ROOT, "create")["data"]["revision"]
                assert node_change(ROOT, "create", rev, UPDATED, tree_reply(CREATED))["success"]
            return node_change(before, op)["data"]["revision"]

        for altered in (dict(before, description="Other"), dict(before, nodes=before["nodes"][::-1]), after):
            assert not node_change(altered, op, preview_revision())["success"]
        for incorrect in (before, dict(after, description="Changed"), dict(after, nodes=after["nodes"][::-1])):
            result = node_change(before, op, preview_revision(), UPDATED, tree_reply(incorrect))
            assert not result["success"] and result["api_calls"][-1]["outcome"] == "unknown"
        for failed in (reply(b"", 403), reply(b"", 429), reply(b"", None, error="timeout")):
            assert not node_change(before, op, preview_revision(), failed)["success"]


def test_segment_denied_rate_limited_timeout_and_inconclusive_readback():
    rev = change()["data"]["revision"]
    for status in (403, 429):
        result = change(LEAF, reply(b"private-error", status), revision=rev)
        assert not result["success"] and result["api_calls"][-1]["http_status"] == status
        assert ("限频" if status == 429 else "权限") in result["message"]
    for responses in ((reply(b"", None, error="timeout"),), (reply(b"", 408),), (UPDATED, reply(b"", 403)),
                      (UPDATED, tree_reply(LEAF)), (UPDATED, tree_reply(dict(LEAF, ranges=[CIDR, "fd00::/8"]))),
                      (UPDATED, tree_reply(dict(LEAF, description="Changed", ranges=[CIDR])))):
        result = change(LEAF, *responses, revision=rev)
        assert not result["success"] and result["api_calls"][-1]["outcome"] == "unknown"
        assert "刷新" in result["message"] and not result["data"]


SUBNETS = ["10.0.0.0/26", "10.0.0.64/26", "10.0.0.128/26", "10.0.0.192/26"]
SPANS = [f"10.0.0.{start}-10.0.0.{start + 63}" for start in range(0, 256, 64)]


def demo_tree(ranges):
    return dict(ROOT, nodes=ROOT["nodes"] + [dict(EMPTY, ranges=ranges)])


def create_batch(scope):
    raw = " " + SUBNETS[0] + "\r\n\n " + SUBNETS[1] + "  "
    preview = node_change(ROOT, "create", value=raw, scope=scope)
    assert preview["data"]["value"] == raw and preview["data"]["values"] == SUBNETS[:2]
    expected = dict(ROOT, nodes=ROOT["nodes"] + [dict(EMPTY, nodes=[], ranges=SUBNETS[:2])])
    assert json.loads(preview["api_calls"][-1]["request"]) == expected
    actual = demo_tree(SPANS[:2][::-1])
    result = node_change(ROOT, "create", preview["data"]["revision"], UPDATED, tree_reply(actual),
                         value=raw, scope=scope)
    check_safe(result)
    assert result["success"] and result["data"]["can_remove"] and result["data"]["values"] == SPANS[:2]
    return actual


def test_segment_create_batch_add_delete_and_cleanup():
    scope = (1, 2)
    root = create_batch(scope)
    for op, selected, actual, returned in (
            ("add", SUBNETS[2:], SPANS[::-1], SPANS[2:]),
            ("delete", SPANS[::2], SPANS[1::2], SPANS[::2])):
        leaf = root["nodes"][-1]
        options = dict(root=root, operation=op, value="\n".join(selected), scope=scope)
        preview = change(leaf, **options)
        assert preview["data"]["values"] == selected
        expected = (leaf["ranges"] + selected if op == "add"
                    else [item for item in leaf["ranges"] if item not in selected])
        assert json.loads(preview["api_calls"][-1]["request"]) == dict(EMPTY, nodes=[], ranges=expected)
        root = demo_tree(actual)
        result = change(leaf, UPDATED, tree_reply(root["nodes"][-1]), revision=preview["data"]["revision"], **options)
        check_safe(result)
        assert result["success"] and result["data"]["can_remove"]
        assert result["data"]["range_count"] == 2 + len(actual)
        assert result["data"]["values"] == returned
    preview = node_change(root, "remove", scope=scope)
    assert preview["data"]["values"] == SPANS[1::2]
    assert json.loads(preview["api_calls"][-1]["request"]) == ROOT
    result = node_change(root, "remove", preview["data"]["revision"], UPDATED, tree_reply(ROOT), scope=scope)
    assert result["success"] and result["data"]["can_create"] and not result["data"]["can_remove"]
    assert result["data"]["values"] == SPANS[1::2]
    assert not node_change(root, "remove", scope=scope)["success"]


def test_segment_empty_create_stops_before_login():
    with transport() as send:
        for value in ("", "  \r\n\t "):
            result = forescout.admin_segments(*WEB, operation="create", value=value)
            assert not result["success"] and not result["api_calls"]
        send.assert_not_called()


def test_segment_invalid_batch_rejects_entire_write():
    for invalid in (SUBNETS[0], CIDR, "10.0.0.7/26", "fd00::/8", "192.168.1.0/26"):
        value = SUBNETS[0] + "\n" + invalid
        assert not node_change(ROOT, "create", value=value)["success"]
        assert not change(EMPTY, root=EXISTING_EMPTY, value=value)["success"]
    valid = "\n".join(SUBNETS)
    rev = change(EMPTY, root=EXISTING_EMPTY, value=valid)["data"]["revision"]
    altered = dict(EXISTING_EMPTY, nodes=EXISTING_EMPTY["nodes"] + [dict(name="New", ranges=[SPANS[-1]])])
    assert not change(EMPTY, root=altered, value=valid, revision=rev)["success"]
    assert not change(EMPTY, root=EXISTING_EMPTY, value=valid.splitlines()[0], revision=rev)["success"]
    for invalid in ("", SPANS[0], SPANS[-1], SUBNETS[1]):
        value = SPANS[0] + "\n" + invalid if invalid else "  "
        assert not change(dict(LEAF, ranges=SPANS[:2]), operation="delete", value=value)["success"]


def test_segment_cleanup_scope_and_external_edits_invalidate_ownership():
    scope = (2, 3)
    root = create_batch(scope)
    for other in ("", (3, 3)):
        assert not node_change(root, "remove", scope=other)["success"]
    for other in (("other.invalid", USER, PASSWORD), (SERVER, "another-user", PASSWORD)):
        assert not node_change(root, "remove", scope=scope, credentials=other)["success"]
    rev = node_change(root, "remove", scope=scope)["data"]["revision"]
    assert not node_change(root, "remove", rev, scope=(2, 4))["success"]
    assert node_change(root, "remove", scope=(2, 4))["success"]
    assert not node_change(demo_tree(SPANS), "remove", rev, scope=scope)["success"]
    assert not node_change(root, "remove", rev, scope=scope)["success"]
    create_batch(scope)
    leaf = root["nodes"][-1]
    assert not change(leaf, root=root, scope=scope, subtree=dict(leaf, description="Changed"),
                      value=SUBNETS[-1])["success"]
    assert not node_change(root, "remove", scope=scope)["success"]


def test_segment_incomplete_batch_readback_never_grants_cleanup():
    scope = (4, 5)
    value = "\n".join(SUBNETS)
    rev = node_change(ROOT, "create", value=value, scope=scope)["data"]["revision"]
    for actual in (demo_tree(SPANS[:-1]), demo_tree(SPANS + [SPANS[0]]),
                   dict(demo_tree(SPANS), description="Modified")):
        result = node_change(ROOT, "create", rev, UPDATED, tree_reply(actual), scope=scope, value=value)
        assert not result["success"] and result["api_calls"][-1]["outcome"] == "unknown"
        assert not node_change(actual, "remove", scope=scope)["success"]
