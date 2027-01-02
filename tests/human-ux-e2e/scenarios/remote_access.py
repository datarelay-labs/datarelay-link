"""Remote Access scenarios HUX-RA-001..008."""
from __future__ import annotations

from framework.assertions import expect_any, expect_contains, expect_effective_result, expect_true, expect_no_mutation_claim
from framework.scenario_api import ScenarioEnv, scenario
from framework.session import CliSession
from framework.types import ExecutionContext, InteractionMode, Layer


def _seed_objects(plane):
    import drlink_v24 as v24

    v24.set_network_object(plane, "office-admin", type="ip", value="203.0.113.10", oneshot=True)
    v24.set_network_object(plane, "lab-host", type="ip", value="198.51.100.50", oneshot=True)
    v24.set_service_object(plane, "ssh", type="tcp", port=22, oneshot=True)


def _create_rule(plane, name="office-ssh", enabled=True):
    import drlink_v24 as v24

    _seed_objects(plane)
    v24.set_access_rule(
        plane,
        "remote",
        name,
        mode="whitelist",
        source="office-admin",
        destination="lab-host",
        service="ssh",
        enabled=enabled,
        oneshot=True,
    )


def _expect_rule_result(session, expected: str) -> None:
    r = session.run("test", "remote-access", "source", "office-admin", "destination", "lab-host", "service", "ssh")
    expect_true(r.rc == 0, "test remote-access failed", evidence=r.combined)
    expect_effective_result(r.combined, expected)


@scenario(
    "HUX-RA-001",
    "Remote Access Rule Wizard",
    execution_context=ExecutionContext.DRLINK_SERVER,
    interaction_mode=InteractionMode.WIZARD,
    layer=Layer.NORMAL,
    domain="remote-access",
)
def hux_ra_001(env: ScenarioEnv) -> None:
    from drlink_v24_wizard import ScriptedIO, set_wizard_io, run_access_rule_wizard
    import drlink_v24 as v24

    h = env.ensure_server()
    _seed_objects(h.server_plane)
    # Drive the real Wizard (ScriptedIO answers) rather than a one-shot CLI create: the first
    # Rule also asks the Policy Mode, then Source, Destination, Service, Enabled, how long the Rule is
    # valid and Review (1 = Apply).
    scripted = ScriptedIO(["whitelist", "office-admin", "lab-host", "ssh", "", "24 hours", "1"])
    set_wizard_io(scripted)
    try:
        rc = run_access_rule_wizard(h.server_plane, "remote-access", "office-ssh")
    finally:
        set_wizard_io(None)
    transcript = "".join(scripted.out)
    expect_true(rc == 0, "Remote Access Wizard did not finish", evidence=transcript)
    expect_contains(transcript, "Review", "Wizard review step was not shown")
    row = h.server_plane._get_rule("remote", "office-ssh")
    expect_true(row is not None, "Rule missing after the Wizard applied", evidence=transcript)
    expect_true(row["enabled"] == 1, "Wizard stored a different Enabled value than reviewed", evidence=transcript)
    expect_true(bool(row["expires_at"]), "Wizard did not store the end that was chosen", evidence=transcript)
    expect_contains(transcript, "Expires     : expires 20", "Review did not show when the Rule ends")
    expect_contains(transcript, "Source      : office-admin", "Review did not show the chosen Source")
    expect_contains(transcript, "Destination : lab-host", "Review did not show the chosen Destination")


@scenario(
    "HUX-RA-002",
    "Remote Access test allow",
    execution_context=ExecutionContext.DRLINK_SERVER,
    interaction_mode=InteractionMode.ONE_SHOT,
    layer=Layer.NORMAL,
    domain="remote-access",
)
def hux_ra_002(env: ScenarioEnv) -> None:
    h = env.ensure_server()
    _create_rule(h.server_plane)
    s = CliSession(root=h.server_root, context=ExecutionContext.DRLINK_SERVER, recorder=env.recorder)
    r = s.run(
        "test",
        "remote-access",
        "source",
        "office-admin",
        "destination",
        "lab-host",
        "service",
        "ssh",
    )
    expect_true(r.rc == 0, "test remote-access failed", evidence=r.combined)
    expect_effective_result(r.combined, "ALLOW")


@scenario(
    "HUX-RA-003",
    "Disable Remote Access Rule",
    execution_context=ExecutionContext.DRLINK_SERVER,
    interaction_mode=InteractionMode.ONE_SHOT,
    layer=Layer.ADVERSARIAL,
    domain="remote-access",
)
def hux_ra_003(env: ScenarioEnv) -> None:
    h = env.ensure_server()
    _create_rule(h.server_plane, "ra-dis")
    s = CliSession(root=h.server_root, context=ExecutionContext.DRLINK_SERVER, recorder=env.recorder)
    _expect_rule_result(s, "ALLOW")
    r = s.run("set", "remote-access", "ra-dis", "disabled", confirm=True)
    expect_true(r.rc == 0, "disable failed", evidence=r.combined)
    _expect_rule_result(s, "DENY")


@scenario(
    "HUX-RA-004",
    "Test result changes after disable",
    execution_context=ExecutionContext.DRLINK_SERVER,
    interaction_mode=InteractionMode.ONE_SHOT,
    layer=Layer.ADVERSARIAL,
    domain="remote-access",
)
def hux_ra_004(env: ScenarioEnv) -> None:
    h = env.ensure_server()
    _create_rule(h.server_plane, "ra-chg", enabled=True)
    s = CliSession(root=h.server_root, context=ExecutionContext.DRLINK_SERVER, recorder=env.recorder)
    disabled = s.run("set", "remote-access", "ra-chg", "disabled", confirm=True)
    expect_true(disabled.rc == 0, "disable failed", evidence=disabled.combined)
    r = s.run(
        "test",
        "remote-access",
        "source",
        "office-admin",
        "destination",
        "lab-host",
        "service",
        "ssh",
    )
    expect_true(r.rc == 0, "test failed", evidence=r.combined)
    expect_effective_result(r.combined, "DENY")


@scenario(
    "HUX-RA-005",
    "Enable Remote Access Rule",
    execution_context=ExecutionContext.DRLINK_SERVER,
    interaction_mode=InteractionMode.ONE_SHOT,
    layer=Layer.ADVERSARIAL,
    domain="remote-access",
)
def hux_ra_005(env: ScenarioEnv) -> None:
    h = env.ensure_server()
    _create_rule(h.server_plane, "ra-en", enabled=False)
    s = CliSession(root=h.server_root, context=ExecutionContext.DRLINK_SERVER, recorder=env.recorder)
    _expect_rule_result(s, "DENY")
    r = s.run("set", "remote-access", "ra-en", "enabled", confirm=True)
    expect_true(r.rc == 0, "enable failed", evidence=r.combined)
    _expect_rule_result(s, "ALLOW")


@scenario(
    "HUX-RA-006",
    "Delete Remote Access Rule",
    execution_context=ExecutionContext.DRLINK_SERVER,
    interaction_mode=InteractionMode.ONE_SHOT,
    layer=Layer.NORMAL,
    domain="remote-access",
)
def hux_ra_006(env: ScenarioEnv) -> None:
    h = env.ensure_server()
    _create_rule(h.server_plane, "ra-del")
    s = CliSession(root=h.server_root, context=ExecutionContext.DRLINK_SERVER, recorder=env.recorder)
    r = s.run("unset", "remote-access", "ra-del", confirm=True)
    expect_true(r.rc == 0, "delete failed", evidence=r.combined)
    expect_true(h.server_plane._get_rule("remote", "ra-del") is None,
                "Remote Access rule remains after delete", evidence=r.combined)


@scenario(
    "HUX-RA-007",
    "Missing Object in Remote Access",
    execution_context=ExecutionContext.DRLINK_SERVER,
    interaction_mode=InteractionMode.ONE_SHOT,
    layer=Layer.ADVERSARIAL,
    domain="remote-access",
)
def hux_ra_007(env: ScenarioEnv) -> None:
    h = env.ensure_server()
    s = CliSession(root=h.server_root, context=ExecutionContext.DRLINK_SERVER, recorder=env.recorder)
    r = s.run(
        "set",
        "remote-access",
        "bad-rule",
        "mode",
        "whitelist",
        "source",
        "missing-net",
        "destination",
        "missing-dst",
        "service",
        "missing-svc",
        "enabled",
    )
    expect_true(r.rc != 0, "Missing objects should fail", evidence=r.combined)
    expect_any(r.combined.lower(), ("not found", "unknown", "missing", "does not exist", "error"))
    expect_no_mutation_claim(r.combined) if "No changes were applied" in r.combined else expect_true(
        "applied" not in r.combined.lower() or "no changes" in r.combined.lower(),
        "Missing clear mutation status",
        evidence=r.combined,
    )


@scenario(
    "HUX-RA-008",
    "Referenced Object deletion blocked",
    execution_context=ExecutionContext.DRLINK_SERVER,
    interaction_mode=InteractionMode.ONE_SHOT,
    layer=Layer.ADVERSARIAL,
    domain="remote-access",
)
def hux_ra_008(env: ScenarioEnv) -> None:
    h = env.ensure_server()
    _create_rule(h.server_plane, "ra-ref")
    s = CliSession(root=h.server_root, context=ExecutionContext.DRLINK_SERVER, recorder=env.recorder)
    r = s.run("unset", "network-object", "office-admin")
    expect_true(r.rc != 0, "Referenced object deletion should fail", evidence=r.combined)
    expect_any(r.combined.lower(), ("referenc", "in use", "used by", "remote-access", "ra-ref"))
