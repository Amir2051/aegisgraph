"""(a) Deterministic scope enforcement: pure-function tests of the gate."""

from __future__ import annotations

import pytest

from app.db.models import RiskTier
from app.policy.scope_gate import ScopeError, ScopeGate, ScopePolicy, narrow, parse_target

POLICY = ScopePolicy(
    allow_domains=["example.com", "*.example.com"],
    deny_domains=["admin.example.com", "*.internal-only.example.com"],
    allow_cidrs=["203.0.113.0/24", "10.20.0.0/16"],
    deny_cidrs=["203.0.113.128/25"],
    max_risk_tier=RiskTier.ACTIVE_PROBE,
)
gate = ScopeGate(POLICY, ("cloudflare-dns.com", "rdap.org"))


@pytest.mark.parametrize(
    "target",
    [
        "example.com",
        "EXAMPLE.COM.",
        "www.example.com",
        "deep.sub.example.com",
        "https://www.example.com/path?q=1",
        "http://example.com:80/",
        "203.0.113.10",
        "203.0.113.0/26",
        "10.20.5.5",  # private, but explicitly allowed
        "[::ffff:203.0.113.10]",  # IPv4-mapped IPv6 normalizes to allowed v4
    ],
)
def test_in_scope_allowed(target):
    d = gate.check_target(target)
    assert d.allowed, d.reason


@pytest.mark.parametrize(
    "target,why",
    [
        ("evil.com", "not in allow_domains"),
        ("example.com.evil.com", "not in allow_domains"),
        ("notexample.com", "not in allow_domains"),
        ("admin.example.com", "deny_domains"),
        ("x.internal-only.example.com", "deny_domains"),
        ("https://admin.example.com/login", "deny_domains"),
        ("http://example.com@evil.com/", "userinfo"),
        ("http://evil.com#@example.com", "not in allow_domains"),
        ("203.0.113.200", "deny_cidrs"),  # deny wins over allow
        ("203.0.113.0/24", "overlaps deny_cidrs"),
        ("198.51.100.1", "not in allow_cidrs"),
        ("127.0.0.1", "hard-denied"),
        ("http://169.254.169.254/latest/meta-data/", "hard-denied"),
        ("[::1]", "hard-denied"),
        ("[::ffff:127.0.0.1]", "hard-denied"),
        ("2130706433", "ambiguous numeric"),  # decimal 127.0.0.1
        ("0x7f.1", "ambiguous numeric"),
        ("017700000001", "ambiguous numeric"),
        ("localhost", "single-label"),
        ("db.local", "internal/reserved"),
        ("ftp://example.com/", "scheme"),
        ("file:///etc/passwd", "scheme"),
        ("https://www.example.com:8443/", "port 8443"),
        ("exa mple.com", "illegal characters"),
        ("", "empty"),
        ("10.0.0.0/8", "not within allow_cidrs"),  # supernet of an allowed range
    ],
)
def test_out_of_scope_blocked(target, why):
    d = gate.check_target(target)
    assert not d.allowed
    assert why in d.reason


def test_idn_homograph_is_not_confused_with_ascii():
    # Cyrillic 'а' in "exаmple.com" → punycode, which is not example.com
    assert not gate.check_target("www.exаmple.com").allowed


def test_hard_deny_cannot_be_overridden_by_policy():
    p = ScopePolicy(allow_cidrs=["0.0.0.0/0", "127.0.0.0/8", "169.254.0.0/16"])
    g = ScopeGate(p)
    assert g.check_target("8.8.8.8").allowed
    assert not g.check_target("127.0.0.1").allowed
    assert not g.check_target("169.254.169.254").allowed


def test_resolved_ip_rebinding_guard():
    assert gate.check_resolved_ip("www.example.com", "93.184.216.34").allowed
    assert not gate.check_resolved_ip("www.example.com", "10.0.0.5").allowed  # private, not allow-listed
    assert gate.check_resolved_ip("www.example.com", "10.20.1.1").allowed  # private but allow-listed
    assert not gate.check_resolved_ip("www.example.com", "127.0.0.1").allowed
    assert not gate.check_resolved_ip("www.example.com", "169.254.169.254").allowed
    assert not gate.check_resolved_ip("www.example.com", "203.0.113.200").allowed  # deny_cidrs


def test_egress_infrastructure_requires_in_scope_subject():
    assert gate.check_egress("https://rdap.org/domain/example.com", subject="example.com").allowed
    assert not gate.check_egress("https://rdap.org/domain/evil.com", subject="evil.com").allowed
    assert not gate.check_egress("https://rdap.org/domain/evil.com").allowed
    # infrastructure host is not itself an investigable target
    assert not gate.check_target("rdap.org").allowed
    assert not gate.check_egress("https://evil.com/", subject="example.com").allowed


def test_check_intent_tool_and_tier():
    assert gate.check_intent("http_inspect", RiskTier.ACTIVE_PROBE, ["https://www.example.com/"]).allowed
    d = gate.check_intent("http_inspect", RiskTier.INTRUSIVE_ACTION, ["https://www.example.com/"])
    assert not d.allowed and "exceeds scope max" in d.reason
    restricted = ScopeGate(POLICY.model_copy(update={"allowed_tools": ["dns_lookup"]}))
    assert not restricted.check_intent("http_inspect", RiskTier.PASSIVE_READ, ["example.com"]).allowed
    # one bad target poisons the whole intent
    assert not gate.check_intent("dns_lookup", RiskTier.PASSIVE_READ, ["example.com", "evil.com"]).allowed


def test_rate_limit():
    g = ScopeGate(POLICY.model_copy(update={"rate_limit_per_target_per_minute": 3}))
    assert [g.check_rate("https://www.example.com/a").allowed for _ in range(4)] == [True, True, True, False]
    assert g.check_rate("example.com").allowed  # separate key


def test_narrow_never_widens():
    operator = ScopePolicy(allow_domains=["*.example.com", "example.com"], allow_cidrs=["203.0.113.0/24"], max_risk_tier=RiskTier.ACTIVE_PROBE)
    llm = ScopePolicy(
        allow_domains=["www.example.com", "evil.com", "*.evil.com"],
        allow_cidrs=["0.0.0.0/0", "203.0.113.0/28"],
        deny_domains=["old.example.com"],
        max_risk_tier=RiskTier.INTRUSIVE_ACTION,
    )
    final = narrow(operator, llm)
    assert final.allow_domains == ["www.example.com"]
    assert final.allow_cidrs == ["203.0.113.0/28"]
    assert "old.example.com" in final.deny_domains
    assert final.max_risk_tier == RiskTier.ACTIVE_PROBE
    g = ScopeGate(final)
    assert not g.check_target("evil.com").allowed
    assert not g.check_target("8.8.8.8").allowed


def test_parse_target_kinds():
    assert parse_target("https://WWW.Example.com:443/x").host == "www.example.com"
    assert parse_target("203.0.113.5:8080").port == 8080
    assert parse_target("[2001:db8::1]:443").kind == "ip"
    with pytest.raises(ScopeError):
        parse_target("http://[::1")
    assert not gate.check_target("http://[::1").allowed
