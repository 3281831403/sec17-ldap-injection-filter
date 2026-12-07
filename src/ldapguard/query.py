"""Directory search construction for a tenant scoped LDAP gateway.

Ordered stages: policy parse, bind dn, subtree scope, filter admission,
query build, page slice.  User text never reaches the directory verbatim: it
is escaped for the distinguished-name and filter grammars separately, and the
resulting dn must stay one level under the tenant base.
"""

from __future__ import annotations

import hashlib
import re

ERROR = "invalid directory request"
STAGES = ("parse", "dn", "scope", "filter", "query", "page")
OPS = ("eq", "co", "sw", "pr")
MAX_ATTRS = 8
MAX_DEPTH = 2
MAX_PAGE = 100
MAX_RDNS = 8
DN_NAME = re.compile(r"^[A-Za-z][A-Za-z0-9-]{0,31}$")
DN_HEX = re.compile(r"[0-9A-Fa-f]{2}")
UNIT = re.compile(r"^[a-z][a-z0-9-]{1,31}$")
ATTR = re.compile(r"^[a-z][a-z0-9-]{1,31}$")
VALUE = re.compile(r"^[\x00-\x7e]{0,64}$")


def _fail():
    raise ValueError(ERROR)


def _text(value, limit, low=1):
    if not isinstance(value, str) or not value.isascii():
        _fail()
    if not low <= len(value) <= limit:
        _fail()
    return value


def _int(value, low, high):
    if isinstance(value, bool) or not isinstance(value, int):
        _fail()
    if not low <= value <= high:
        _fail()
    return value


def _items(value, low, high):
    if not isinstance(value, list) or not low <= len(value) <= high:
        _fail()
    return value


def _exact(value, keys):
    if not isinstance(value, dict) or set(value) != set(keys):
        _fail()
    return value


def _object(value, required, optional=()):
    if not isinstance(value, dict):
        _fail()
    if not set(required) <= set(value) <= set(required) | set(optional):
        _fail()
    return value


def _skip(stage, reason):
    return {
        "state": "skipped",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "allowed": False,
        "reason": reason,
    }


def _rejected(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "allowed": False,
        "reason": reason,
    }


def _escape_dn(value):
    out = []
    for char in value:
        if char in "\\,+\"<>;=#":
            out.append("\\" + char)
        elif char == "\x00":
            out.append("\\00")
        else:
            out.append(char)
    return "".join(out)


def _escape_filter(value):
    out = []
    for char in value:
        if char in "\\*()":
            out.append("\\%02x" % ord(char))
        elif char == "\x00":
            out.append("\\00")
        else:
            out.append(char)
    return "".join(out)


def profile():
    """Report the vocabulary and numeric windows of the gateway."""
    return {
        "stages": list(STAGES),
        "ops": list(OPS),
        "depth": [1, MAX_DEPTH],
        "page": [1, MAX_PAGE],
        "attributes": [1, MAX_ATTRS],
    }


def parse_dn(text):
    """Split a distinguished name into normalised (type, value) pairs."""
    value = _text(text, 256)
    triples = []
    label = []
    payload = []
    in_value = False
    seen_eq = False

    def emit(char):
        (payload if in_value else label).append(char)

    index = 0
    while index < len(value):
        char = value[index]
        if char == "\\":
            index += 1
            if index >= len(value):
                _fail()
            pair = value[index : index + 2]
            if len(pair) == 2 and DN_HEX.fullmatch(pair) is not None:
                emit(chr(int(pair, 16)))
                index += 2
                continue
            emit(value[index])
            index += 1
            continue
        if char == "=" and not in_value:
            in_value = True
            seen_eq = True
        elif char == ",":
            triples.append((label, payload, seen_eq))
            label, payload, in_value, seen_eq = [], [], False, False
        else:
            emit(char)
        index += 1
    triples.append((label, payload, seen_eq))
    parsed = []
    for raw_name, raw_value, has_eq in triples:
        if not has_eq:
            _fail()
        name = "".join(raw_name).strip()
        if DN_NAME.match(name) is None:
            _fail()
        parsed.append((name.lower(), "".join(raw_value)))
    if not 1 <= len(parsed) <= MAX_RDNS:
        _fail()
    return parsed


def compile_directory(document):
    """Validate the gateway document and pre-parse the tenant base."""
    if not isinstance(document, dict) or set(document) != {"directory"}:
        _fail()
    raw = _exact(document["directory"], ("base_dn", "tenant", "attributes", "ops", "max_depth", "max_page"))
    base = _text(raw["base_dn"], 192, 8)
    rdns = parse_dn(base)
    tenant = _text(raw["tenant"], 32, 2)
    if UNIT.match(tenant) is None:
        _fail()
    if tenant not in [item[1] for item in rdns]:
        _fail()
    attributes = []
    for item in _items(raw["attributes"], 1, MAX_ATTRS):
        name = _text(item, 32, 2)
        if ATTR.match(name) is None or name in attributes:
            _fail()
        attributes.append(name)
    ops = []
    for item in _items(raw["ops"], 1, len(OPS)):
        if item not in OPS or item in ops:
            _fail()
        ops.append(item)
    depth = _int(raw["max_depth"], 1, MAX_DEPTH)
    page = _int(raw["max_page"], 1, MAX_PAGE)
    return {
        "state": "parsed",
        "stage": "parse",
        "stages": list(STAGES[:1]),
        "base_dn": base,
        "base_rdns": rdns,
        "tenant": tenant,
        "attributes": attributes,
        "ops": ops,
        "max_depth": depth,
        "max_page": page,
    }


def build_dn(parsed, user):
    """Escape the user name and hang it one level under the tenant base."""
    if parsed.get("state") != "parsed":
        return parsed
    name = _text(user, 64)
    dn = "uid=" + _escape_dn(name) + "," + parsed["base_dn"]
    rdns = parse_dn(dn)
    state = dict(parsed)
    state.update(
        {
            "state": "dn",
            "stage": "dn",
            "stages": list(STAGES[:2]),
            "user": name,
            "dn": dn,
            "rdns": rdns,
        }
    )
    return state


def check_scope(dn_state):
    """Require the built dn to sit inside the tenant subtree at one level."""
    if dn_state.get("state") != "dn":
        return dn_state
    base = dn_state["base_rdns"]
    rdns = dn_state["rdns"]
    span = len(rdns) - len(base)
    if span < 1 or span > dn_state["max_depth"]:
        return _skip("scope", "depth")
    if rdns[len(rdns) - len(base) :] != base:
        return _skip("scope", "base")
    state = dict(dn_state)
    state.update(
        {
            "state": "scoped",
            "stage": "scope",
            "stages": list(STAGES[:3]),
        }
    )
    return state


def check_filter(scoped, request):
    """Admit only registered attributes and operators before any query."""
    if scoped.get("state") != "scoped":
        return scoped
    req = _exact(request, ("attr", "op", "value"))
    name = _text(req["attr"], 32, 2)
    operator = _text(req["op"], 8, 2)
    value = _text(req["value"], 64, 0)
    if VALUE.match(value) is None:
        _fail()
    if name not in scoped["attributes"]:
        return _skip("filter", "attribute")
    if operator not in scoped["ops"]:
        return _skip("filter", "operator")
    state = dict(scoped)
    state.update(
        {
            "state": "filtered",
            "stage": "filter",
            "stages": list(STAGES[:4]),
            "attr": name,
            "op": operator,
            "value": value,
        }
    )
    return state


def build_query(filtered):
    """Escape the value and assemble the filter string."""
    if filtered.get("state") != "filtered":
        return filtered
    value = _escape_filter(filtered["value"])
    operator = filtered["op"]
    if operator == "pr":
        text = "(%s=*)" % filtered["attr"]
    elif operator == "co":
        text = "(%s=*%s*)" % (filtered["attr"], value)
    elif operator == "sw":
        text = "(%s=%s*)" % (filtered["attr"], value)
    else:
        text = "(%s=%s)" % (filtered["attr"], value)
    state = dict(filtered)
    state.update(
        {
            "state": "queried",
            "stage": "query",
            "stages": list(STAGES[:5]),
            "filter": text,
        }
    )
    return state


def paginate(queried, hits, start, limit):
    """Slice a bounded page out of the identifiers the backend returned."""
    if queried.get("state") != "queried":
        return queried
    entries = []
    for item in _items(hits, 0, 32):
        entries.append(_text(item, 192, 8))
    total = len(entries)
    first = _int(start, 1, max(total, 1))
    size = _int(limit, 1, queried["max_page"])
    page = entries[first - 1 : first - 1 + size]
    return {
        "state": "paged",
        "stage": "page",
        "stages": list(STAGES),
        "allowed": True,
        "start": first,
        "limit": size,
        "total": total,
        "entries": page,
        "filter": queried["filter"],
        "dn": queried["dn"],
        "digest": hashlib.sha256(queried["filter"].encode("ascii")).hexdigest()[:16],
    }


def run_search(document, user, request, hits, start, limit):
    """Drive parse, dn, scope, filter, query and page in order."""
    try:
        parsed = compile_directory(document)
    except (ValueError, TypeError):
        return _rejected("parse", "malformed_directory")
    try:
        dn_state = build_dn(parsed, user)
    except (ValueError, TypeError, KeyError):
        return _rejected("dn", "malformed_user")
    if dn_state["state"] != "dn":
        return dn_state
    try:
        scoped = check_scope(dn_state)
    except (ValueError, TypeError):
        return _rejected("scope", "malformed_dn")
    if scoped["state"] != "scoped":
        return scoped
    try:
        filtered = check_filter(scoped, request)
    except (ValueError, TypeError, KeyError):
        return _rejected("filter", "malformed_request")
    if filtered["state"] != "filtered":
        return filtered
    try:
        queried = build_query(filtered)
    except (ValueError, TypeError):
        return _rejected("query", "malformed_value")
    if queried["state"] != "queried":
        return queried
    try:
        return paginate(queried, hits, start, limit)
    except (ValueError, TypeError):
        return _rejected("page", "malformed_page")