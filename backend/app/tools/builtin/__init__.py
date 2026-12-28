"""Safe starter tools. All network access goes through ToolContext → egress gateway."""

from __future__ import annotations

from app.tools.builtin import dns, http_inspect, indicators, rdap


def register_builtins(reg) -> None:
    for mod in (dns, rdap, http_inspect, indicators):
        reg.register(mod.SPEC)
