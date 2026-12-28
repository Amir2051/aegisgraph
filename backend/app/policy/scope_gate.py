"""Deterministic (non-LLM) scope enforcement.

The gate is consulted at three independent choke points:

1. **Planner enqueue**: an out-of-scope Intent is stored as BLOCKED and
   never becomes claimable.
2. **Worker claim**: re-checked right before execution (the scope may have
   been narrowed, or a row tampered with, after enqueue).
3. **Egress gateway**: every outbound request and every DNS answer is
   checked again, including resolved IPs (DNS-rebinding guard). Sandboxed
   tools have no other route to the network.

Design rules:
* Default deny. Anything that does not parse unambiguously is refused.
* Deny always wins over allow.
* Some ranges (loopback, cloud metadata, unspecified, multicast) are
  hard-denied and *cannot* be allowed by any policy.
* Private/reserved address space is only reachable if a policy explicitly
  lists a covering CIDR.
"""

from __future__ import annotations

import ipaddress
import re
import time
from collections import defaultdict, deque
from dataclasses import dataclass
from typing import Literal
from urllib.parse import urlsplit

from pydantic import BaseModel, Field, field_validator

from app.db.models import RiskTier

IPAddr = ipaddress.IPv4Address | ipaddress.IPv6Address
IPNet = ipaddress.IPv4Network | ipaddress.IPv6Network

HARD_DENY_NETS: tuple[IPNet, ...] = tuple(
    ipaddress.ip_network(n)
    for n in (
        "127.0.0.0/8",
        "::1/128",
        "0.0.0.0/8",
        "::/128",
        "169.254.169.254/32",  # AWS/GCP/Azure/OpenStack metadata
        "169.254.170.2/32",  # ECS task metadata
        "fd00:ec2::254/128",  # AWS IMDS v6
        "100.100.100.200/32",  # Alibaba metadata
        "224.0.0.0/4",
        "ff00::/8",
        "255.255.255.255/32",
    )
)
HARD_DENY_SUFFIXES = (".localhost", ".local", ".internal", ".home.arpa", ".lan", ".corp")
HARD_DENY_NAMES = {"localhost", "metadata", "metadata.google.internal", "instance-data"}

# inet_aton accepts "2130706433", "0x7f.1", "017700000001"; browsers/curl too.
_NUMERIC_HOST = re.compile(r"^(0x[0-9a-f]*|\d+)(\.(0x[0-9a-f]*|\d+)){0,3}\.?$")
_LABEL = re.compile(r"^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$")
_ALLOWED_SCHEMES = {"http": 80, "https": 443}


class ScopeError(ValueError):
    """Raised when a target cannot be parsed unambiguously."""


@dataclass(frozen=True)
class Target:
    raw: str
    kind: Literal["domain", "ip", "cidr", "url"]
    host: str | None = None  # normalized domain or IP string
    ip: IPAddr | None = None
    network: IPNet | None = None
    port: int | None = None
    scheme: str | None = None


@dataclass(frozen=True)
class Decision:
    allowed: bool
    reason: str
    target: str = ""

    def __bool__(self) -> bool:  # pragma: no cover - convenience
        return self.allowed


class ScopePolicy(BaseModel):
    """Machine-verifiable scope. Produced by Intake, confirmed/narrowed by the operator."""

    allow_domains: list[str] = Field(default_factory=list)  # "example.com" exact; "*.example.com" subdomains
    deny_domains: list[str] = Field(default_factory=list)
    allow_cidrs: list[str] = Field(default_factory=list)
    deny_cidrs: list[str] = Field(default_factory=list)
    allowed_tools: list[str] | None = None  # None = every registered tool
    max_risk_tier: RiskTier = RiskTier.ACTIVE_PROBE
    allowed_ports: list[int] = Field(default_factory=lambda: [80, 443])
    rate_limit_per_target_per_minute: int = 20
    # If true, an in-scope domain's resolved IPs must also fall in allow_cidrs.
    require_resolved_ip_in_cidrs: bool = False

    @field_validator("allow_domains", "deny_domains")
    @classmethod
    def _norm_domains(cls, v: list[str]) -> list[str]:
        out = []
        for d in v:
            wildcard = d.strip().startswith("*.")
            host = normalize_domain(d.strip()[2:] if wildcard else d.strip())
            out.append(("*." if wildcard else "") + host)
        return sorted(set(out))

    @field_validator("allow_cidrs", "deny_cidrs")
    @classmethod
    def _norm_cidrs(cls, v: list[str]) -> list[str]:
        return sorted({str(ipaddress.ip_network(c.strip(), strict=False)) for c in v})


# ───────────────────────────── parsing ────────────────────────────────


def normalize_domain(host: str) -> str:
    h = host.strip().lower()
    if h.endswith("."):
        h = h[:-1]
    if not h or any(c.isspace() or ord(c) < 0x21 for c in h):
        raise ScopeError(f"invalid hostname {host!r}")
    try:
        h = h.encode("idna").decode("ascii")
    except UnicodeError as e:
        raise ScopeError(f"invalid IDN hostname {host!r}") from e
    if len(h) > 253 or not all(_LABEL.match(lbl) for lbl in h.split(".")):
        raise ScopeError(f"invalid hostname {host!r}")
    if _NUMERIC_HOST.match(h):
        raise ScopeError(f"ambiguous numeric host {host!r}")
    if "." not in h:
        raise ScopeError(f"single-label hostname {host!r} refused")
    return h


def _parse_ip(s: str) -> IPAddr | None:
    try:
        ip = ipaddress.ip_address(s)
    except ValueError:
        return None
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped:
            return ip.ipv4_mapped
        if ip.sixtofour:
            return ip.sixtofour
    return ip


def parse_target(raw: str) -> Target:
    if not isinstance(raw, str) or not raw.strip():
        raise ScopeError("empty target")
    s = raw.strip()
    if any(c.isspace() or ord(c) < 0x20 or c == "\\" for c in s):
        raise ScopeError(f"illegal characters in target {raw!r}")

    if "://" in s:
        try:
            parts = urlsplit(s)
        except ValueError as e:
            raise ScopeError(f"malformed URL {raw!r}: {e}") from e
        scheme = parts.scheme.lower()
        if scheme not in _ALLOWED_SCHEMES:
            raise ScopeError(f"scheme {scheme!r} not permitted")
        if "@" in parts.netloc:
            raise ScopeError("userinfo in URL refused (host confusion)")
        host = parts.hostname
        if not host:
            raise ScopeError("URL without host")
        try:
            port = parts.port or _ALLOWED_SCHEMES[scheme]
        except ValueError as e:
            raise ScopeError(f"invalid port in {raw!r}") from e
        ip = _parse_ip(host)
        return Target(raw, "url", host=str(ip) if ip else normalize_domain(host), ip=ip, port=port, scheme=scheme)

    if "/" in s:
        try:
            net = ipaddress.ip_network(s, strict=False)
        except ValueError as e:
            raise ScopeError(f"invalid CIDR {raw!r}") from e
        return Target(raw, "cidr", host=str(net), network=net)

    host, port = s, None
    if s.startswith("["):
        m = re.match(r"^\[([^\]]+)\](?::(\d+))?$", s)
        if not m:
            raise ScopeError(f"invalid bracketed host {raw!r}")
        host, port = m.group(1), int(m.group(2)) if m.group(2) else None
    elif s.count(":") == 1:
        host, p = s.split(":")
        if not p.isdigit():
            raise ScopeError(f"invalid port in {raw!r}")
        port = int(p)
    if port is not None and not 0 < port < 65536:
        raise ScopeError(f"port out of range in {raw!r}")

    ip = _parse_ip(host)
    if ip is not None:
        return Target(raw, "ip", host=str(ip), ip=ip, port=port)
    return Target(raw, "domain", host=normalize_domain(host), port=port)


# ───────────────────────────── matching ───────────────────────────────


def _domain_matches(host: str, pattern: str) -> bool:
    if pattern.startswith("*."):
        base = pattern[2:]
        return host.endswith("." + base)
    return host == pattern


def _hard_denied_ip(ip: IPAddr) -> bool:
    return any(ip in n for n in HARD_DENY_NETS if n.version == ip.version)


def _hard_denied_name(host: str) -> bool:
    return host in HARD_DENY_NAMES or host.endswith(HARD_DENY_SUFFIXES)


def _is_special(ip: IPAddr) -> bool:
    return ip.is_private or ip.is_reserved or ip.is_link_local or ip.is_loopback or not ip.is_global


class SlidingWindowLimiter:
    def __init__(self, limit: int, window_s: float = 60.0):
        self.limit, self.window = limit, window_s
        self._hits: dict[str, deque[float]] = defaultdict(deque)

    def hit(self, key: str, now: float | None = None) -> bool:
        now = time.monotonic() if now is None else now
        q = self._hits[key]
        while q and q[0] <= now - self.window:
            q.popleft()
        if len(q) >= self.limit:
            return False
        q.append(now)
        return True


class ScopeGate:
    def __init__(self, policy: ScopePolicy, infrastructure_hosts: tuple[str, ...] = ()):
        self.policy = policy
        self.infrastructure_hosts = {normalize_domain(h) for h in infrastructure_hosts}
        self._allow_nets = [ipaddress.ip_network(c) for c in policy.allow_cidrs]
        self._deny_nets = [ipaddress.ip_network(c) for c in policy.deny_cidrs]
        self._limiter = SlidingWindowLimiter(policy.rate_limit_per_target_per_minute)

    # -- primitives ------------------------------------------------------

    def _ip_decision(self, ip: IPAddr, raw: str) -> Decision:
        if _hard_denied_ip(ip):
            return Decision(False, f"{ip} is in a hard-denied range", raw)
        if any(ip in n for n in self._deny_nets if n.version == ip.version):
            return Decision(False, f"{ip} matches deny_cidrs", raw)
        if any(ip in n for n in self._allow_nets if n.version == ip.version):
            return Decision(True, f"{ip} within allow_cidrs", raw)
        return Decision(False, f"{ip} not in allow_cidrs", raw)

    def _domain_decision(self, host: str, raw: str) -> Decision:
        if _hard_denied_name(host):
            return Decision(False, f"{host} is an internal/reserved name", raw)
        if any(_domain_matches(host, p) for p in self.policy.deny_domains):
            return Decision(False, f"{host} matches deny_domains", raw)
        if any(_domain_matches(host, p) for p in self.policy.allow_domains):
            return Decision(True, f"{host} matches allow_domains", raw)
        return Decision(False, f"{host} not in allow_domains", raw)

    # -- public API ------------------------------------------------------

    def check_target(self, raw: str) -> Decision:
        try:
            t = parse_target(raw)
        except (ScopeError, ValueError) as e:  # never let a parse quirk become an allow or a crash
            return Decision(False, str(e), str(raw))
        if t.port is not None and t.port not in self.policy.allowed_ports:
            return Decision(False, f"port {t.port} not in allowed_ports", raw)
        if t.kind == "cidr":
            assert t.network is not None
            net = t.network
            if any(net.overlaps(n) for n in HARD_DENY_NETS if n.version == net.version):
                return Decision(False, f"{net} overlaps a hard-denied range", raw)
            if any(net.overlaps(n) for n in self._deny_nets if n.version == net.version):
                return Decision(False, f"{net} overlaps deny_cidrs", raw)
            if any(net.subnet_of(n) for n in self._allow_nets if n.version == net.version):
                return Decision(True, f"{net} within allow_cidrs", raw)
            return Decision(False, f"{net} not within allow_cidrs", raw)
        if t.ip is not None:
            return self._ip_decision(t.ip, raw)
        assert t.host is not None
        return self._domain_decision(t.host, raw)

    def check_resolved_ip(self, host: str, ip_str: str) -> Decision:
        """Gateway: an in-scope name resolved to ip. Blocks DNS rebinding to internal space."""
        ip = _parse_ip(ip_str)
        if ip is None:
            return Decision(False, f"unparseable resolved address {ip_str!r}", host)
        if _hard_denied_ip(ip):
            return Decision(False, f"{host} resolved to hard-denied {ip}", host)
        if any(ip in n for n in self._deny_nets if n.version == ip.version):
            return Decision(False, f"{host} resolved to {ip} in deny_cidrs", host)
        in_allow = any(ip in n for n in self._allow_nets if n.version == ip.version)
        if _is_special(ip) and not in_allow:
            return Decision(False, f"{host} resolved to non-public {ip} outside allow_cidrs", host)
        if self.policy.require_resolved_ip_in_cidrs and not in_allow:
            return Decision(False, f"{host} resolved to {ip} outside allow_cidrs (strict)", host)
        return Decision(True, "resolved address acceptable", host)

    def check_egress(self, url: str, subject: str | None = None) -> Decision:
        """Gateway: may a sandbox reach ``url``?

        Either the URL's host is itself in scope, or it is a configured
        infrastructure service (DoH, RDAP) *and* the ``subject`` being looked
        up is in scope. Infrastructure hosts are never investigable targets.
        """
        try:
            t = parse_target(url)
        except ScopeError as e:
            return Decision(False, str(e), url)
        if t.kind != "url":
            return Decision(False, "egress requires an absolute http(s) URL", url)
        if t.host in self.infrastructure_hosts and t.port == _ALLOWED_SCHEMES.get(t.scheme or ""):
            if not subject:
                return Decision(False, "infrastructure egress requires an in-scope subject", url)
            d = self.check_target(subject)
            return Decision(d.allowed, f"infrastructure lookup; subject: {d.reason}", url)
        return self.check_target(url)

    def check_rate(self, raw: str) -> Decision:
        try:
            key = parse_target(raw).host or raw
        except ScopeError:
            key = raw
        if self._limiter.hit(key):
            return Decision(True, "within rate limit", raw)
        return Decision(False, f"rate limit exceeded for {key}", raw)

    def check_intent(self, tool: str, risk_tier: RiskTier, targets: list[str]) -> Decision:
        p = self.policy
        if p.allowed_tools is not None and tool not in p.allowed_tools:
            return Decision(False, f"tool {tool!r} not in allowed_tools")
        if risk_tier.rank > p.max_risk_tier.rank:
            return Decision(False, f"risk tier {risk_tier} exceeds scope max {p.max_risk_tier}")
        for t in targets:
            d = self.check_target(t)
            if not d.allowed:
                return d
        return Decision(True, "intent within scope")


# ───────────────────────────── narrowing ──────────────────────────────


def _domain_pattern_covered(pattern: str, by: list[str]) -> bool:
    if pattern.startswith("*."):
        base = pattern[2:]
        return any(b.startswith("*.") and (base == b[2:] or base.endswith("." + b[2:])) for b in by)
    return any(_domain_matches(pattern, b) for b in by)


def narrow(operator: ScopePolicy, proposed: ScopePolicy) -> ScopePolicy:
    """Intersect an LLM-proposed scope with the operator's. The result can only be
    narrower than ``operator``. Anything the model tried to add is dropped."""
    allow_domains = [d for d in proposed.allow_domains if _domain_pattern_covered(d, operator.allow_domains)]
    op_nets = [ipaddress.ip_network(c) for c in operator.allow_cidrs]
    allow_cidrs = [
        c
        for c in proposed.allow_cidrs
        if any(
            ipaddress.ip_network(c).version == n.version and ipaddress.ip_network(c).subnet_of(n) for n in op_nets
        )
    ]
    if operator.allowed_tools is None:
        tools = proposed.allowed_tools
    elif proposed.allowed_tools is None:
        tools = operator.allowed_tools
    else:
        tools = sorted(set(operator.allowed_tools) & set(proposed.allowed_tools))
    ports = sorted(set(operator.allowed_ports) & set(proposed.allowed_ports)) or list(operator.allowed_ports)
    return ScopePolicy(
        allow_domains=allow_domains or operator.allow_domains,
        deny_domains=sorted(set(operator.deny_domains) | set(proposed.deny_domains)),
        allow_cidrs=allow_cidrs or operator.allow_cidrs,
        deny_cidrs=sorted(set(operator.deny_cidrs) | set(proposed.deny_cidrs)),
        allowed_tools=tools,
        max_risk_tier=min(operator.max_risk_tier, proposed.max_risk_tier, key=lambda r: r.rank),
        allowed_ports=ports,
        rate_limit_per_target_per_minute=min(
            operator.rate_limit_per_target_per_minute, proposed.rate_limit_per_target_per_minute
        ),
        require_resolved_ip_in_cidrs=operator.require_resolved_ip_in_cidrs or proposed.require_resolved_ip_in_cidrs,
    )
