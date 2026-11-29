"""Two evidence patterns the rule-based diagnosis collected or could collect but never concluded on.

SCN-03: the device logs showed a new spanning-tree root and seven topology changes on BLR-SW-01, yet the diagnosis said
"no fault". SCN-02: half of Singapore timed out while its path worked; a more specific route at the core (10.20.10.96/28 via
New York) was never read. Both rules are generic: they key on evidence, never on scenario names, and their limits are tested
(a couple of topology changes, or a route pointing back to its own site, is not a fault).
"""
from app.engine import DiagnosisEngine
from app.engine.schema import DiagnosisRequest, FaultDomain
from app.network.repository import load_scenario


def diagnose(scenario_id: str, with_sites: bool = True):
    incident = load_scenario(scenario_id).incident
    request = DiagnosisRequest(scenario_id=scenario_id, description=f"{incident.title}. {incident.description}",
                               site_ids=incident.affected_site_ids if with_sites else [])
    return DiagnosisEngine().diagnose_with_records(request)


def test_spanning_tree_instability_is_a_switching_fault() -> None:
    diagnosis, _ = diagnose("SCN-03-BLR-ROGUE-STP-ROOT")
    assert diagnosis.fault.fault_domain == FaultDomain.SWITCHING and diagnosis.fault.device_ids == ["BLR-SW-01"]
    assert diagnosis.confidence.level.value == "medium", "what moved the root is not observed"
    assert "root for VLAN 10 moved to a bridge behind GigabitEthernet1/0/7" in diagnosis.fault.root_cause
    codes = {item.code for item in diagnosis.evidence if item.evidence_id in diagnosis.fault.supporting_evidence_ids}
    assert codes == {"STP_ROOT_CHANGE", "STP_TOPOLOGY_CHANGE"}


def test_a_spanning_tree_loop_is_no_longer_called_link_congestion() -> None:
    diagnosis, _ = diagnose("P3-STP-LOOP-NYC")
    assert diagnosis.fault.fault_domain == FaultDomain.SWITCHING and diagnosis.fault.device_ids == ["NYC-SW-01"]


def test_a_couple_of_topology_changes_are_not_a_fault() -> None:
    """SCN-02's decoy: two topology changes on SIN-SW-01 in forty minutes is normal port activity."""
    diagnosis, records = diagnose("SCN-02-SIN-ORIGIN-ANOMALY")
    assert any(r.tool == "get_device_logs" and r.arguments["device_id"] == "SIN-SW-01" for r in records)
    assert diagnosis.fault.fault_domain != FaultDomain.SWITCHING
    for scenario_id in ("ADV-NYC-WAN-FLAP", "ADV-BLR-OSPF-AUTH-MISMATCH"):  # one informational topology change each
        assert diagnose(scenario_id)[0].fault.fault_domain != FaultDomain.SWITCHING


def test_a_misrouted_return_path_is_a_routing_fault() -> None:
    diagnosis, records = diagnose("SCN-02-SIN-ORIGIN-ANOMALY")
    assert records[-1].tool == "get_routing_state" and records[-1].arguments == {"device_id": "CORE-RTR-01", "prefix": "10.20.0.0/17"}
    assert diagnosis.fault.fault_domain == FaultDomain.ROUTING
    assert diagnosis.fault.device_ids == ["CORE-RTR-01", "NYC-RTR-01"]
    assert diagnosis.fault.root_cause.startswith("CORE-RTR-01 installed 10.20.10.96/28 (part of SIN's addresses) via NYC-RTR-01")
    supporting = {item.code for item in diagnosis.evidence if item.evidence_id in diagnosis.fault.supporting_evidence_ids}
    assert supporting == {"ROUTES_ADDED", "DNS_TIMEOUTS"}, "the failing clients are inside the misrouted prefix"
    assert diagnosis.confidence.level.value == "high"


def test_the_return_path_check_runs_only_when_nothing_else_explained_the_failure() -> None:
    for scenario_id in ("WAN-FAILURE", "SHARED-DEVICE-FAILURE", "DNS-RESOLUTION-FAILURE", "FIREWALL-BLOCKING", "PACKET-LOSS",
                        "SCN-03-BLR-ROGUE-STP-ROOT"):
        for with_sites in (True, False):
            _, records = diagnose(scenario_id, with_sites)
            assert not any(r.tool == "get_routing_state" and r.arguments.get("prefix") for r in records), scenario_id


def test_a_route_back_to_its_own_site_is_not_a_return_path_fault() -> None:
    """Routes at the core for the site's own addresses that point at that site are how it should be."""
    from app.engine.correlation import correlate
    from app.engine.evidence import build_catalog
    from app.engine.executor import ToolExecutor
    from app.network.repository import load_topology
    executor = ToolExecutor("BASELINE")
    executor.execute("get_routing_state", {"device_id": "CORE-RTR-01", "prefix": "10.20.0.0/17"})
    correlation = correlate(executor.records, build_catalog(executor.records), load_topology(), ["SIN"])
    assert correlation.top is None or correlation.top.domain != FaultDomain.ROUTING
