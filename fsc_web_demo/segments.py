"""Demo-IPAM 节点和批量范围变更。只使用服务端刚读取的数据。"""
import hmac
import ipaddress
import json
import re
import secrets
from collections import Counter

from .i18n import t


TARGET = "Demo-IPAM"
_PREVIEW_KEY = secrets.token_bytes(32)
# 进程重启即失效。只记录已创建并回读通过的演示叶节点摘要。
_owned = {}


def _walk(node, path=()):
    yield node, path
    for child in node.get("nodes") or []:
        yield from _walk(child, path + (node["name"],))


def complete_leaf(raw, shown):
    """实机可能省略空叶的 ranges 和 nodes。拒绝回写被脱敏的字段。"""
    if raw["name"] != TARGET or raw.get("nodes") or raw.keys() - shown.keys():
        return False
    fields = dict(name=TARGET, nodes=[], ranges=raw.get("ranges") or [])
    if raw.get("description") is not None:
        fields["description"] = raw["description"]
    return fields == shown


def _whole_tree(root, shown):
    """整树 PUT 必须能逐项保留服务端返回的所有字段。"""
    if root["name"] != "*root" or not isinstance(root.get("nodes"), list):
        return False
    names = set()
    for (node, _), (view, _) in zip(_walk(root), _walk(shown)):
        name = node["name"].strip().casefold()
        if (name in names or node.keys() - view.keys()
                or any(value is None or (key != "nodes" and value != view[key])
                       for key, value in node.items())):
            return False
        names.add(name)
    return True


def select(root, data, owner):
    # 同时检查原始名称与展示字段。重名时不能依赖按名称读取的子树定位。
    matches = [(node, shown, path) for (node, path), (shown, _) in zip(_walk(root), _walk(data["node"]))
               if node["name"].strip().casefold() == TARGET.casefold()]
    whole = _whole_tree(root, data["node"])
    error = ""
    owned = False
    if not matches:
        error = t("api.admin.missing") if whole else t("api.admin.root_unsafe")
    elif len(matches) > 1:
        error = t("api.admin.duplicate_node")
    else:
        node, shown, path = matches[0]
        if not path or node.get("nodes"):
            error = t("api.admin.not_leaf")
        elif not complete_leaf(node, shown):
            error = t("api.admin.incomplete")
        else:
            owned = len(path) == 1 and _owned.get(owner) == digest(node)
    if not owned:
        _owned.pop(owner, None)
    data.update(editable=not error, edit_message=error, can_create=whole and not matches, can_remove=whole and owned)
    return (None, ()) if error else (shown, path)


def change_node(root, data, operation, values):
    """整树只允许追加或移除根目录下的演示节点，保留其余节点的原始结构和顺序。"""
    children = root.get("nodes")
    if operation == "create" and data["can_create"]:
        check_conflicts(root, values)
        return dict(root, nodes=children + [dict(name=TARGET, nodes=[], ranges=values)])
    if operation == "remove" and data["can_remove"]:
        return dict(root, nodes=[child for child in children if child["name"] != TARGET])
    raise ValueError(t("api.admin.changed"))


def digest(content):
    # 只在当前进程内校验预览，页面不能自行指定目标内容。
    snapshot = json.dumps(content, sort_keys=True)
    return hmac.digest(_PREVIEW_KEY, snapshot.encode(), "sha256").hex()


def set_owned(owner, node=None):
    if node is None:
        _owned.pop(owner, None)
    else:
        _owned[owner] = digest(node)


def _bounds(value):
    """把主机、IPv4 CIDR 和起止范围统一为闭区间，其他格式按原文保留。"""
    try:
        if "-" in value:
            start, end = value.split("-", 1)
            low, high = ipaddress.IPv4Address(start.strip()), ipaddress.IPv4Address(end.strip())
            if low <= high:
                return low, high
        else:
            network = ipaddress.IPv4Network(value.strip())
            return network.network_address, network.broadcast_address
    except ValueError:
        pass
    return value


def parse_values(operation, value):
    values = [line.strip() for line in value.splitlines() if line.strip()]
    if operation == "delete":
        if not values or len(set(values)) != len(values):
            raise ValueError(t("api.admin.invalid_delete"))
    elif operation in ("add", "create"):
        if not values or any(
                not re.fullmatch(r"[0-9.]+/[0-9]{1,2}", item) or not isinstance(_bounds(item), tuple)
                for item in values):
            raise ValueError(t("api.admin.cidr"))
        values = [str(ipaddress.IPv4Network(item)) for item in values]
    return values


def can_display(values, safe):
    """新增前核对两种回读格式，避免写入后因脱敏而无法回收。"""
    if safe(TARGET, name=True) != TARGET:
        return False
    for cidr in values:
        start, end = _bounds(cidr)
        span = f"{start}-{end}"
        if safe(cidr) != cidr or safe(span) != span:
            return False
    return True


def check_conflicts(root, values):
    spans = sorted(map(_bounds, values))
    if any(a[1] >= b[0] for a, b in zip(spans, spans[1:])):
        raise ValueError(t("api.admin.conflict"))
    for node, _ in _walk(root):
        for item in node.get("ranges") or []:
            span = _bounds(item)
            if isinstance(span, tuple) and any(start <= span[1] and end >= span[0] for start, end in spans):
                raise ValueError(t("api.admin.conflict"))


def change(root, leaf, operation, values):
    ranges = leaf["ranges"]
    if operation == "add":
        check_conflicts(root, values)
        return dict(leaf, ranges=ranges + values)
    counts = Counter(map(_bounds, ranges))
    if any(item not in ranges or counts[_bounds(item)] != 1 for item in values):
        raise ValueError(t("api.admin.invalid_delete"))
    return dict(leaf, ranges=[item for item in ranges if item not in values])


def verified(expected, actual):
    # 允许服务端调整顺序或把 CIDR 展开成起止范围。
    return (expected.get("description") == actual.get("description")
            and Counter(map(_bounds, expected["ranges"])) == Counter(map(_bounds, actual.get("ranges") or [])))


def added_ranges(actual, values):
    by_span = {_bounds(item): item for item in actual.get("ranges") or []}
    return [by_span[_bounds(item)] for item in values]


def verified_creation(before, raw, after, values):
    """新增节点可被服务端重排和展开网段，移除它后原始树必须完全一致。"""
    others = [node for node in raw.get("nodes") or [] if node["name"] != TARGET]
    if not _whole_tree(raw, after["node"]) or dict(raw, nodes=others) != before:
        return None
    added = [node for node in raw["nodes"] if node["name"] == TARGET]
    if len(added) != 1 or added[0].get("nodes") or not verified(dict(ranges=values), added[0]):
        return None
    return added[0]
