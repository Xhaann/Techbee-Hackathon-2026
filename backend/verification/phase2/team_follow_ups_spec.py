"""The specialist team follows up on what its evidence shows, inside the same 10-call budget.

Two team misses on the SCN incident set, both found by reproducing them:
- SCN-02: half of Singapore timed out while its path worked. The team spent its ten calls without reading the core router's
  routes for Singapore's addresses, and the route-change finding carried no meaning for the reasoning (nor did it say where
  the new route pointed), so a more specific route sending 10.20.10.96/28 to New York was never found.
- SCN-07: everything was slow everywhere. The team saw two congested links and stopped there with no conclusion; it never
  asked what filled them. The QoS engine shows a bulk transfer saturating the shared metro link at the onset.
The rules key on evidence (a working path plus site timeouts, a congested segment), never on scenario names. Their limits
are tested: a route back to the site's own router or through the core is normal, congestion alone is not a fault, loop signs
on the congested link send the team to spanning tree instead, and a plan the evidence does not question runs unchanged.
"""
from datetime import datetime, timezone
from pathlib import Path

import pytest

from app.engine.executor import MAX_TOOL_CALLS, ToolExecutor
from app.engine.evidence import build_catalog
from app.engine.schema import EvidenceItem, EvidenceType, FaultDomain
from app.network.repository import load_scenario
from app.protocols.cards import CARD_BY_ID
from app.reasoning.evidence_model import misdirected
from app.reasoning.inference import calibrate, posterior, supports_fault
from app.reasoning.report import analyze
from app.reasoning.specialists import AGENTS, Scope, coordinate, investigate
from verification.api.helpers import ApiHarness


def scope_of(scenario_id: str, with_sites: bool = True) -> Scope:
    dataset, card = load_scenario(scenario_id), CARD_BY_ID.get(scenario_id)
    text = " ".join([dataset.incident.title, dataset.incident.description, *dataset.incident.symptoms])
    return Scope(scenario_id, tuple(dataset.incident.affected_site_ids) if with_sites else (), (), (),
                 tuple(card.unaffected_sites) if card else (), text)


def team(scenario_id: str, with_sites: bool = True):
    scope = scope_of(scenario_id, with_sites)
    run = investigate(scope)
    return run, analyze(run.evidence, scope, load_scenario(scenario_id).scenario.onset_at, run.executed)


def calls(run) -> list[tuple[str, dict]]:
    return [(check.tool, check.arguments) for check in run.executed]


def item(evidence_id: str, code: str, summary: str, device_id: str | None = None,
         kind: EvidenceType = EvidenceType.OBSERVED_FINDING) -> EvidenceItem:
    return EvidenceItem(evidence_id=evidence_id, call_id="C1", tool="test", evidence_type=kind, code=code, device_id=device_id,
                        summary=summary, timestamp=datetime(2026, 4, 22, 9, 1, tzinfo=timezone.utc))


# ---------- SCN-02: the misrouted return path ----------

def test_the_team_reads_the_core_routes_and_finds_the_misrouted_subnet() -> None:
    run, report = team("SCN-02-SIN-ORIGIN-ANOMALY")
    assert ("get_routing_state", {"device_id": "CORE-RTR-01", "prefix": "10.20.0.0/16"}) in calls(run)
    assert len(run.executed) == MAX_TOOL_CALLS
    assert report.fault_supported and report.leading == FaultDomain.ROUTING
    assert report.explanation.summary.startswith("Most likely routing")
    assert "10.20.10.96/28 via NYC-RTR-01" in report.explanation.summary, "the subnet and where it now goes, from the evidence"
    by_id = {e.evidence_id: e for e in run.evidence}
    root = report.causal.roots[0]
    assert root["code"] == "ROUTES_ADDED" and any(by_id[e].code == "DNS_TIMEOUTS" for e in root["explains"])
    assert report.self_evaluation.verdict == "sound" and report.self_evaluation.calibrated_confidence == "medium"
    assert not report.contradictions


def test_the_follow_up_takes_the_last_planned_check_s_place() -> None:
    run, _ = team("SCN-02-SIN-ORIGIN-ANOMALY")
    planned = coordinate(scope_of("SCN-02-SIN-ORIGIN-ANOMALY"))
    assert [c.key for c in run.executed[:-1]] == [c.key for c in planned[:-1]], "everything before the held check runs as planned"
    assert planned[-1].key not in {c.key for c in run.executed} and planned[-1] in run.plan, "the displaced check stays listed"


def test_route_changes_say_where_the_new_route_points() -> None:
    executor = ToolExecutor("SCN-02-SIN-ORIGIN-ANOMALY")
    executor.execute("get_routing_state", {"device_id": "CORE-RTR-01", "prefix": "10.20.0.0/16"})
    (found,) = build_catalog(executor.records)
    assert found.summary == "1 routes added on CORE-RTR-01 (10.20.10.96/28 via NYC-RTR-01)"
    assert [r.record_id for r in found.references] == ["RC-S02-001"], "provenance is the route-change record, unchanged"
    executor = ToolExecutor("WAN-FAILURE")
    executor.execute("get_routing_state", {"device_id": "CORE-RTR-01"})
    withdrawn = next(e for e in build_catalog(executor.records) if e.code == "ROUTES_WITHDRAWN")
    assert withdrawn.summary == "3 routes withdrawn on CORE-RTR-01 (10.20.10.0/24, 10.20.20.0/24, 10.20.99.0/24)"


@pytest.mark.parametrize("summary, expected", [
    ("1 routes added on CORE-RTR-01 (10.20.10.96/28 via NYC-RTR-01)", [("10.20.10.96/28", "SIN", "NYC-RTR-01", "NYC")]),
    ("1 routes added on CORE-RTR-01 (10.100.100.32/27 via NYC-RTR-01)", [("10.100.100.32/27", "DC1", "NYC-RTR-01", "NYC")]),
    ("3 routes added on CORE-RTR-01 (10.10.10.0/24, 10.10.20.0/24, 10.10.99.0/24 via NYC-RTR-01)", []),  # back to its own site
    ("1 routes added on SIN-RTR-01 (10.100.100.32/27 via CORE-RTR-01)", []),  # transit through the core
    ("2 routes added on CORE-RTR-02 (10.30.10.0/24 via BLR-RTR-01)", []),
    ("1 routes added on CORE-RTR-01 (10.20.10.96/28)", []),  # no next hop known
    ("1 routes added on CORE-RTR-01 (10.20.10.96/28 via XYZ-RTR-09)", []),  # not a router we know
    ("1 routes added on CORE-RTR-01 (192.168.5.0/24 via NYC-RTR-01)", []),  # not one of our sites' addresses
])
def test_only_routes_that_send_a_site_s_addresses_to_another_site_count(summary: str, expected: list) -> None:
    assert misdirected(item("E1", "ROUTES_ADDED", summary, "CORE-RTR-01")) == expected


def test_a_withdrawal_is_never_a_misdirection() -> None:
    assert misdirected(item("E1", "ROUTES_WITHDRAWN", "1 routes withdrawn on CORE-RTR-01 (10.20.10.96/28 via NYC-RTR-01)")) == []


def test_a_working_path_counts_against_routing_unless_a_route_misdirects_some_hosts() -> None:
    reachable = item("E1", "PATH_REACHABLE", "Layer-3 path SIN-SW-01 -> DC1-SRV-APP-01 is reachable", "SIN-SW-01",
                     EvidenceType.OBSERVED_RESULT)
    restored = item("E2", "ROUTES_ADDED", "3 routes added on CORE-RTR-01 (10.10.10.0/24, 10.10.20.0/24 via NYC-RTR-01)", "CORE-RTR-01")
    leaked = item("E2", "ROUTES_ADDED", "1 routes added on CORE-RTR-01 (10.20.10.96/28 via NYC-RTR-01)", "CORE-RTR-01")
    assert calibrate([reachable, restored], None)[0].weight > 0
    assert calibrate([reachable, leaked], None)[0].weight == 0


@pytest.mark.parametrize("scenario_id", ["WAN-FAILURE", "DNS-RESOLUTION-FAILURE", "FIREWALL-BLOCKING", "SHARED-DEVICE-FAILURE",
                                         "BASELINE", "P3-HEALTHY-BUSY", "P3-STP-LOOP-NYC", "SCN-05-EDGE-NAT-RULE-SHADOW"])
def test_no_return_path_read_without_its_evidence(scenario_id: str) -> None:
    """A broken path, no timeouts at the site, or a fault already supported: the core routes are not read for the site."""
    run = investigate(Scope(scenario_id, ("SIN",), text="Users can't reach ERP") if scenario_id in ("BASELINE", "P3-HEALTHY-BUSY")
                      else scope_of(scenario_id))
    assert not [args for tool, args in calls(run) if tool == "get_routing_state" and "prefix" in args]


def test_without_a_site_the_team_has_nothing_to_follow_up() -> None:
    run, report = team("SCN-02-SIN-ORIGIN-ANOMALY", with_sites=False)
    assert not [args for tool, args in calls(run) if tool == "get_routing_state" and "prefix" in args]
    assert not report.fault_supported, "it says so instead of guessing"


# ---------- SCN-07: congestion is a symptom; what fills the link is the cause ----------

def test_the_team_asks_what_fills_the_congested_link() -> None:
    run, report = team("SCN-07-METRO-PATCH-CONGESTION")
    assert ("analyze_protocol", {"protocol": "qos", "site_id": "NYC"}) in calls(run) and len(run.executed) == MAX_TOOL_CALLS
    assert report.fault_supported and report.leading in (FaultDomain.INTERFACE_LINK, FaultDomain.SHARED_INFRASTRUCTURE,
                                                         FaultDomain.WAN_ISP)
    by_id = {e.evidence_id: e for e in run.evidence}
    root = report.causal.roots[0]
    assert root["code"] == "QOS_LINK_SATURATION" and "bulk transfer" in root["summary"]
    assert {by_id[e].code for e in root["explains"]} == {"PATH_SEGMENT_CONGESTED"}, "the congested links are effects, not causes"
    assert "saturated at 98% by bulk transfer" in report.explanation.summary
    assert report.self_evaluation.calibrated_confidence == "low", "one confirmed measurement; not overstated"


def test_congestion_alone_is_not_a_fault() -> None:
    """Without what filled the link, two congested segments (utilisation with drops) do not name a cause."""
    run, _ = team("SCN-07-METRO-PATCH-CONGESTION")
    without = [e for e in run.evidence if e.code != "QOS_LINK_SATURATION"]
    assert any(e.code == "PATH_SEGMENT_CONGESTED" for e in without)
    assert not supports_fault(posterior(calibrate(without, None)))


def congested(end_a: str, end_b: str) -> EvidenceItem:
    return item("E1", "PATH_SEGMENT_CONGESTED", f"Link LNK-X ({end_a} Gi0/0/1 <-> {end_b} Gi1/0/24) runs at up to 99% utilisation with "
                "loss or drops but no error growth; congestion is suspected rather than a physical fault", end_a, EvidenceType.INFERRED_FINDING)


def test_loop_signs_on_the_congested_link_send_the_team_to_spanning_tree() -> None:
    scope = Scope("P3-STP-LOOP-NYC", ("NYC",))
    flap = item("E2", "MAC_FLAP", "Host flapping between port Gi1/0/24 and port Gi1/0/5", "NYC-SW-01", EvidenceType.RECORD)
    link = congested("NYC-RTR-01", "NYC-SW-01")
    assert AGENTS["transport"].follow_up(scope, [link, flap], []) == []
    (check,) = AGENTS["switching"].follow_up(scope, [link, flap], [])
    assert (check.tool, check.arguments) == ("analyze_protocol", {"protocol": "stp", "site_id": "NYC"})
    elsewhere = item("E2", "MAC_FLAP", "Host flapping", "SIN-SW-01", EvidenceType.RECORD)  # not on the congested link
    assert AGENTS["transport"].follow_up(scope, [link, elsewhere], [])[0].arguments["protocol"] == "qos"
    changes = [item(f"E{n}", "STP_TOPOLOGY_CHANGE", "Topology Change Trap for vlan 10", "NYC-SW-01", EvidenceType.RECORD)
               for n in range(2, 4)]
    assert AGENTS["switching"].follow_up(scope, [link, *changes], []) == [], "two topology changes are normal port activity"


def test_a_layer_2_loop_is_still_found_as_switching() -> None:
    run, report = team("P3-STP-LOOP-NYC")
    assert ("analyze_protocol", {"protocol": "stp", "site_id": "NYC"}) in calls(run)
    assert report.leading == FaultDomain.SWITCHING


@pytest.mark.parametrize("scenario_id", ["P3-HEALTHY-BUSY", "BASELINE"])
def test_busy_and_healthy_networks_get_no_follow_up_and_no_fault(scenario_id: str) -> None:
    scope = Scope(scenario_id, ("NYC",), text="Everything is a little slow today")
    run = investigate(scope)
    report = analyze(run.evidence, scope, load_scenario(scenario_id).scenario.onset_at, run.executed)
    assert [c.key for c in run.executed] == [c.key for c in coordinate(scope)]
    assert not report.fault_supported


# ---------- the budget and the unchanged plans ----------

@pytest.mark.parametrize("scenario_id", sorted(CARD_BY_ID))
def test_every_team_run_stays_within_the_budget(scenario_id: str) -> None:
    run = investigate(scope_of(scenario_id))
    assert len(run.executed) <= MAX_TOOL_CALLS
    assert not [r for r in run.records if r.error_code == "BUDGET_EXHAUSTED"], "no call is attempted past the budget"


@pytest.mark.parametrize("scenario_id", ["WAN-FAILURE", "PACKET-LOSS", "ADV-METRO-FIBRE-DEGRADATION", "P3-QOS-REMARK-NYC",
                                         "SCN-01-NYC-WAN-FLAP-STORM", "SCN-03-BLR-ROGUE-STP-ROOT", "SCN-06-HUB-VPN-PSK-AND-ROUTE"])
def test_a_plan_the_evidence_does_not_question_runs_as_before(scenario_id: str) -> None:
    scope = scope_of(scenario_id)
    run = investigate(scope)
    assert [c.key for c in run.executed] == [c.key for c in coordinate(scope)] and run.plan == coordinate(scope)


def test_the_api_lists_the_follow_up_and_the_check_it_replaced(tmp_path: Path) -> None:
    api = ApiHarness(tmp_path)
    body = {"scenario_id": "SCN-02-SIN-ORIGIN-ANOMALY", "site_ids": ["SIN"],
            "description": "About half of the Singapore desktops can't reach ERP, file shares or DNS since around 09:00"}
    result = api.post("/diagnosis/multi-agent", body, as_="operator").json()
    steps = {(s["tool"], s["arguments"].get("device_id") or s["arguments"].get("protocol")): s["executed"] for s in result["plan"]}
    assert steps[("get_routing_state", "CORE-RTR-01")] is True and steps[("analyze_protocol", "arp")] is False
    assert result["tool_calls"] == 10 and result["reasoning"]["leading"] == "routing"
    assert api.post("/diagnosis/multi-agent", body, as_="viewer").status_code == 403, "RBAC unchanged"
