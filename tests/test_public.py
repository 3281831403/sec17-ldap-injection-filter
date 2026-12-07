"""Public acceptance tests for LDAP request construction."""

from __future__ import annotations

import pytest

from ldapguard import (
    STAGES,
    build_dn,
    build_query,
    check_filter,
    check_scope,
    compile_directory,
    paginate,
    parse_dn,
    profile,
    run_search,
)

BASE = "ou=acme,dc=example,dc=com"
TENANT = "acme"


def directory(**over):
    raw = {
        "base_dn": BASE,
        "tenant": TENANT,
        "attributes": ["uid", "mail", "cn"],
        "ops": ["eq", "co", "sw", "pr"],
        "max_depth": 2,
        "max_page": 100,
    }
    raw.update(over)
    return {"directory": raw}


def parsed(**over):
    return compile_directory(directory(**over))


def dn_state(user="alice", **over):
    return build_dn(parsed(**over), user)


def manual(dn, **over):
    base = parsed(**over)
    state = dict(base)
    state.update({"state": "dn", "stage": "dn", "stages": list(STAGES[:2]), "dn": dn, "rdns": parse_dn(dn)})
    return state


def request(**over):
    raw = {"attr": "uid", "op": "eq", "value": "alice"}
    raw.update(over)
    return raw


def filtered(**over):
    return check_filter(check_scope(dn_state()), request(**over))


def test_policy_windows_and_base_shape():
    front = profile()
    assert front["stages"] == list(STAGES)
    assert front["page"] == [1, 100]
    assert compile_directory(directory(max_page=100))["max_page"] == 100
    with pytest.raises(ValueError):
        compile_directory(directory(max_page=101))
    with pytest.raises(ValueError):
        compile_directory(directory(attributes=["uid", "uid"]))
    with pytest.raises(ValueError):
        compile_directory(directory(base_dn="ou=other,dc=example,dc=com"))


def test_user_text_is_escaped_before_it_becomes_a_dn():
    state = dn_state()
    assert state["state"] == "dn" and state["dn"] == "uid=alice," + BASE
    assert len(state["rdns"]) == 4

    injected = dn_state(user="x,evilou=acme")
    assert injected["dn"] == "uid=x\\,evilou\\=acme," + BASE
    assert len(injected["rdns"]) == 4

    esc = parse_dn("uid=a\\,b,ou=acme,dc=example,dc=com")
    assert len(esc) == 4 and esc[0] == ("uid", "a,b")

    with pytest.raises(ValueError):
        parse_dn("uid=a,ou=acme\\")


def test_scope_compares_components_not_text():
    assert check_scope(dn_state())["state"] == "scoped"

    forged = manual("uid=x,evilou=acme,dc=example,dc=com")
    state = check_scope(forged)
    assert state["state"] == "skipped" and state["reason"] == "base"
    assert state["stages"] == list(STAGES[:3])

    deep = manual("uid=x,ou=sub,ou=acme,dc=example,dc=com", max_depth=1)
    assert check_scope(deep)["reason"] == "depth"

    outside = manual("uid=x,ou=other,dc=example,dc=com")
    assert check_scope(outside)["reason"] in ("base", "depth")


def test_filter_admission_and_escaping():
    assert filtered()["state"] == "filtered"

    for bad in ("ui", "uidx", "UID"):
        state = check_filter(check_scope(dn_state()), request(attr=bad))
        assert state["state"] == "skipped" and state["reason"] == "attribute"

    assert check_filter(check_scope(dn_state()), request(op="sub"))["reason"] == "operator"

    wildcard = build_query(filtered(value="a*c"))
    assert wildcard["filter"] == "(uid=a\\2ac)"

    nul = build_query(filtered(value="a\x00b"))
    assert nul["filter"] == "(uid=a\\00b)"

    multi = build_query(filtered(op="co", value="ali*ce"))
    assert multi["filter"] == "(uid=*ali\\2ace*)"


def test_page_bounds_and_result_shape():
    hits = ["uid=a," + BASE, "uid=b," + BASE, "uid=c," + BASE]
    done = run_search(directory(), "alice", request(), hits, 2, 2)
    assert done["state"] == "paged" and done["stages"] == list(STAGES)
    assert done["entries"] == hits[1:] and done["total"] == 3

    with pytest.raises(ValueError):
        paginate(build_query(filtered()), hits, 1, 101)
    with pytest.raises(ValueError):
        paginate(build_query(filtered()), hits, 4, 1)