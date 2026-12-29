#!/usr/bin/env python3
"""Service-level diagnosis blocks for existing show/status views (UX-03).

Read-only and side-effect free: functions take already collected facts and never
run commands, change policy or open outbound connections. Every stage is one of:

  OK          evidence says the stage works
  FAILED      evidence says the stage is broken (first one is actionable)
  NOT TESTED  no evidence was collected; never reported as healthy

Evidence kinds keep configuration, observation and external reachability apart:
``configured`` (stored state), ``observed`` (read-only local probe),
``externally unverified`` (needs a probe from outside; never claimed).
"""
from __future__ import annotations

from typing import Callable, List, NamedTuple, Optional

OK = "OK"
FAILED = "FAILED"
NOT_TESTED = "NOT TESTED"

CONFIGURED = "configured"
OBSERVED = "observed"
EXTERNAL = "externally unverified"


class Stage(NamedTuple):
    name: str
    state: str
    evidence: str
    detail: str = ""
    action: str = ""


def first_failing(stages: List[Stage]) -> Optional[Stage]:
    for stage in stages:
        if stage.state == FAILED:
            return stage
    return None


def render_diagnosis(stages: List[Stage]) -> str:
    """Concise block: first failing stage + next action; one compact stage line."""
    failing = first_failing(stages)
    untested = [s.name for s in stages if s.state == NOT_TESTED]
    lines = ["", "Diagnosis:"]
    if failing:
        lines.append("  First failing stage: %s - %s" % (failing.name, failing.detail or "failed"))
        if failing.action:
            lines.append("  Next action: %s" % failing.action)
    else:
        lines.append("  No failing stage was observed.")
        if untested:
            lines.append(
                "  Not tested: %s. This is not evidence of external connectivity."
                % ", ".join(untested)
            )
    lines.append(
        "  Stages: "
        + "; ".join("%s=%s (%s)" % (s.name, s.state, s.evidence) for s in stages)
    )
    return "\n".join(lines) + "\n"


# --- Remote Access (published Remote Service) --------------------------------


def remote_service_stages(
    row,
    *,
    runtime_level: str,
    management_verified: Optional[bool],
    effective_status: str,
    paused: bool,
) -> List[Stage]:
    enabled = bool(row["enabled"])
    pending = bool(row["pending_allocation"]) or row["endpoint_port"] is None
    stages: List[Stage] = []
    if not enabled:
        return [Stage("Remote Service", NOT_TESTED, CONFIGURED, "service is disabled")]
    stages.append(
        Stage(
            "Reservation",
            FAILED if pending else OK,
            CONFIGURED,
            "public endpoint is not allocated yet" if pending else "",
            "system synchronize" if pending else "",
        )
    )
    stages.append(
        Stage(
            "Endpoint",
            FAILED if pending else OK,
            CONFIGURED,
            "no endpoint to publish" if pending else "",
            "system synchronize" if pending else "",
        )
    )
    stages.append(
        Stage(
            "Policy for source",
            NOT_TESTED,
            CONFIGURED,
            "Server-owned; evaluate on Server: show remote-access <RULE> impact",
        )
    )
    if paused:
        stages.append(
            Stage("Tunnel/Agent", FAILED, OBSERVED, "Agent runtime is intentionally paused",
                  "resume the Agent runtime, then show remote-service %s" % row["name"])
        )
    elif runtime_level != "Healthy":
        stages.append(
            Stage("Tunnel/Agent", FAILED, OBSERVED,
                  "Agent runtime is %s" % (runtime_level or "unknown"), "system diagnostics")
        )
    elif management_verified is False:
        stages.append(
            Stage("Tunnel/Agent", FAILED, OBSERVED,
                  "Server management identity could not be verified",
                  "system diagnostics; on the Server: show managed-hosts")
        )
    elif effective_status != "HEALTHY":
        stages.append(
            Stage("Tunnel/Agent", FAILED, OBSERVED,
                  "current proxy generation could not be confirmed",
                  "system synchronize")
        )
    else:
        stages.append(Stage("Tunnel/Agent", OK, OBSERVED))
    stages.append(
        Stage(
            "Target reachability",
            NOT_TESTED,
            EXTERNAL,
            "target application availability is not established by this status",
        )
    )
    return stages


# --- Internet Access ----------------------------------------------------------


def internet_access_stages(
    *, mode, enforcement: str, enabled_rules: int, proxy_error: Optional[str]
) -> List[Stage]:
    stages: List[Stage] = []
    stages.append(
        Stage(
            "Proxy",
            FAILED if proxy_error else OK,
            CONFIGURED,
            "proxy endpoint unavailable (%s)" % proxy_error if proxy_error else "",
            "system diagnostics" if proxy_error else "",
        )
    )
    enf = str(enforcement or "enabled").lower()
    if mode is None:
        stages.append(Stage("Source/destination policy", FAILED, CONFIGURED,
                            "no policy configured; all requests are denied",
                            "set internet-access"))
    elif enf == "disabled":
        stages.append(Stage("Source/destination policy", FAILED, CONFIGURED,
                            "enforcement is disabled; all requests are denied",
                            "set internet-access enabled"))
    elif str(mode).lower() == "whitelist" and enabled_rules == 0:
        stages.append(Stage("Source/destination policy", FAILED, CONFIGURED,
                            "no enabled allow Rule; all requests are denied",
                            "set internet-access"))
    else:
        stages.append(Stage("Source/destination policy", OK, CONFIGURED))
    stages.append(Stage("DNS", NOT_TESTED, EXTERNAL,
                        "resolution is checked per destination, not by this status"))
    stages.append(Stage("Upstream connection", NOT_TESTED, EXTERNAL,
                        "upstream reachability is not established by this status"))
    return stages


# --- AI Access ----------------------------------------------------------------


def ai_access_stages(
    *,
    mode,
    enforcement: str,
    enabled_rules: Optional[int],
    executor_readiness: Optional[str],
) -> List[Stage]:
    enf = str(enforcement or "enabled").lower()
    stages: List[Stage] = [
        Stage("Endpoint/TLS", NOT_TESTED, EXTERNAL,
              "endpoint and certificate are checked by system diagnostics"),
        Stage("Verified identity", NOT_TESTED, CONFIGURED,
              "identity is verified on each request, not by this status"),
    ]
    if mode is None:
        stages.append(Stage("Effective permission", FAILED, CONFIGURED,
                            "no policy configured; all requests are denied", "set ai-access"))
    elif enf == "disabled":
        stages.append(Stage("Effective permission", FAILED, CONFIGURED,
                            "enforcement is disabled; all requests are denied",
                            "set ai-access enabled"))
    elif enabled_rules is None:
        stages.append(Stage("Effective permission", NOT_TESTED, CONFIGURED,
                            "enabled rules could not be read"))
    elif str(mode).lower() == "whitelist" and enabled_rules == 0:
        stages.append(Stage("Effective permission", FAILED, CONFIGURED,
                            "no Rule is in effect (each one is disabled or expired, or there is none); "
                            "all requests are denied", "set ai-access"))
    else:
        stages.append(Stage("Effective permission", OK, CONFIGURED))
    if executor_readiness is None:
        stages.append(Stage("Executor readiness", NOT_TESTED, CONFIGURED,
                            "executor profile could not be read"))
    elif executor_readiness == "Configured":
        stages.append(Stage("Executor readiness", OK, CONFIGURED))
    elif str(executor_readiness).strip().lower() == "unknown":
        # A stored approval that nothing here exercised is untested, not a failure.
        stages.append(Stage("Executor readiness", NOT_TESTED, CONFIGURED,
                            "executor profile is Unknown (not verified; nothing here says it "
                            "cannot run commands). Query it read-only first",
                            "system diagnostics mcp"))
    else:
        stages.append(Stage("Executor readiness", FAILED, CONFIGURED,
                            "executor profile is %s" % executor_readiness,
                            "system diagnostics"))
    return stages


def collect_executor_readiness(plane) -> Optional[str]:
    try:
        status = plane.native_mcp_runtime_status()
        readiness = str(status.get("readiness"))
        return "%s (%s)" % (readiness, status.get("reason")) if readiness == "Not ready" else readiness
    except Exception:
        return None


def enabled_rule_count(plane, table: str) -> Optional[int]:
    """Rules that decide now; one whose time is over allows nothing (drlink_rule_expiry)."""
    from drlink_rule_expiry import rule_in_effect

    if table != "ai_policy_rules":
        raise ValueError(table)
    try:
        return sum(rule_in_effect(row) for row in plane.conn.execute("SELECT * FROM " + table))
    except Exception:
        return None
