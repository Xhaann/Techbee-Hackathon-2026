"""Request errors are the caller's (422), never a server fault (500), and free text a person types is stored without secrets.

Regressions found by driving every route with edge-case input:
- GET /incidents answered 500 when start >= end, or when start/end had no time zone or a non-UTC offset.
- POST /diagnosis and /diagnosis/advanced answered 500 for an unknown site; /diagnosis/multi-agent accepted it and spent
  tool calls on a site that doesn't exist.
- Reasons, notes and resolution summaries were stored verbatim, secrets included, although titles and descriptions are
  redacted on the same records.
"""
from pathlib import Path

import pytest

from verification.api.helpers import ApiHarness

SECRET = "password=Hunter2Hunter2xyz"
LEAK = "Hunter2Hunter2xyz"


@pytest.mark.parametrize("params", [
    {"start": "2026-04-30T09:00:00Z", "end": "2026-04-30T09:00:00Z"},
    {"start": "2026-05-01T09:00:00Z", "end": "2026-04-30T09:00:00Z"},
    {"start": "2026-04-30T09:00:00"},
    {"end": "2026-04-30T09:00:00+05:30"},
])
def test_an_invalid_incident_time_filter_is_a_validation_error(api: ApiHarness, params: dict) -> None:
    api.create_incident()
    response = api.get("/incidents", params=params)
    assert response.status_code == 422, response.text
    assert response.json()["error"]["code"] == "VALIDATION_ERROR"
    assert response.json()["error"]["message"].startswith("Invalid incident filter:")


def test_a_valid_incident_time_filter_still_works(api: ApiHarness) -> None:
    created = api.create_incident()
    response = api.get("/incidents", params={"start": "2000-01-01T00:00:00Z", "end": "2100-01-01T00:00:00Z"})
    assert response.status_code == 200
    assert [item["incident_id"] for item in response.json()["items"]] == [created["incident_id"]]


@pytest.mark.parametrize("path, body", [
    ("/diagnosis", {"scenario_id": "WAN-FAILURE", "description": "users down", "site_ids": ["NOPE"]}),
    ("/diagnosis/advanced", {"diagnosis": {"scenario_id": "WAN-FAILURE", "description": "users down", "site_ids": ["NOPE"]}}),
    ("/diagnosis/multi-agent", {"scenario_id": "WAN-FAILURE", "site_ids": ["NOPE"]}),
    ("/diagnosis/multi-agent", {"scenario_id": "WAN-FAILURE", "site_ids": ["SIN"], "unaffected_site_ids": ["NOPE"]}),
])
def test_an_unknown_site_is_a_validation_error_on_every_diagnosis_route(api: ApiHarness, path: str, body: dict) -> None:
    response = api.post(path, body)
    assert response.status_code == 422, response.text
    assert response.json()["error"]["message"] == "Unknown site identifiers: NOPE"


def test_multi_agent_still_runs_for_known_sites(api: ApiHarness) -> None:
    response = api.post("/diagnosis/multi-agent", {"scenario_id": "WAN-FAILURE", "site_ids": ["SIN"], "unaffected_site_ids": ["NYC"]})
    assert response.status_code == 200, response.text
    assert response.json()["tool_calls"] > 0


def stored(api: ApiHarness, incident_id: str) -> str:
    return (Path(api.settings.incident_store_dir) / f"{incident_id}.json").read_text()


def test_no_lifecycle_text_stores_a_secret(api: ApiHarness) -> None:
    incident = api.diagnosed("WAN-FAILURE")
    incident_id = incident["incident_id"]

    def version() -> int:
        return api.incident(incident_id)["version"]

    def ok(response) -> None:
        assert response.status_code in (200, 201), response.text
        assert LEAK not in response.text
        assert LEAK not in stored(api, incident_id)

    ok(api.patch(f"/incidents/{incident_id}", {"expected_version": version(), "severity": "critical", "reason": f"wider {SECRET}"}))
    ok(api.patch(f"/incidents/{incident_id}", {"expected_version": version(), "priority": "p2", "reason": f"urgent {SECRET}"}))
    ok(api.post(f"/incidents/{incident_id}/classification", {"expected_version": version(), "fault_domain": "wan_isp",
                                                            "reason": f"carrier confirmed {SECRET}"}))
    ok(api.post(f"/incidents/{incident_id}/escalations", {"expected_version": version(), "team": f"Carrier {SECRET}",
                                                         "priority": "p1", "reason": f"ticket {SECRET}"}))
    escalation = f"ESC-{incident_id[4:]}-01"
    ok(api.patch(f"/incidents/{incident_id}/escalations/{escalation}", {"expected_version": version(), "status": "assigned",
                                                                       "note": f"accepted {SECRET}", "assigned_team": f"WAN {SECRET}"}))
    ok(api.patch(f"/incidents/{incident_id}/escalations/{escalation}", {"expected_version": version(), "status": "closed",
                                                                       "note": "done"}))
    ok(api.post(f"/incidents/{incident_id}/resolution", {"expected_version": version(), "action": "propose",
                                                        "summary": f"Replaced the optic {SECRET}", "fault_domain": "wan_isp",
                                                        "notes": [f"note {SECRET}"], "responsible_team": f"WAN {SECRET}"}))
    ok(api.patch(f"/incidents/{incident_id}", {"expected_version": version(), "status": "monitoring", "reason": f"watching {SECRET}"}))
    ok(api.post(f"/incidents/{incident_id}/resolution", {"expected_version": version(), "action": "verify", "approved": True,
                                                        "note": f"loss 0% {SECRET}"}))
    ok(api.post(f"/incidents/{incident_id}/close", {"expected_version": version(), "note": f"closed {SECRET}"}))
    ok(api.post(f"/incidents/{incident_id}/reopen", {"expected_version": version(), "reason": f"back again {SECRET}"}))
    record = api.incident(incident_id)
    assert record["status"] == "investigating"
    assert "[redacted]" in record["resolutions"][0]["summary"]
    assert any("[redacted]" in event["description"] for event in record["timeline"])


def test_redaction_keeps_ordinary_text_intact(api: ApiHarness) -> None:
    incident = api.diagnosed("WAN-FAILURE")
    response = api.post(f"/incidents/{incident['incident_id']}/classification", {
        "expected_version": incident["version"], "fault_domain": "wan_isp", "reason": "Carrier confirmed the circuit WAN-SIN-0001 is down"})
    assert response.status_code == 200
    assert any("Carrier confirmed the circuit WAN-SIN-0001 is down" in event["description"] for event in response.json()["timeline"])


def test_a_site_cannot_be_both_affected_and_unaffected(api: ApiHarness) -> None:
    response = api.post("/diagnosis/multi-agent", {"scenario_id": "WAN-FAILURE", "site_ids": ["SIN", "NYC"], "unaffected_site_ids": ["SIN"]})
    assert response.status_code == 422, response.text
    assert response.json()["error"]["message"] == "A site can't be both affected and unaffected: SIN"


def trace(api: ApiHarness, scenario: str, **params) -> dict:
    response = api.get("/observability/journey", params={"scenario_id": scenario, "destination": "DC1-SRV-APP-01", **params})
    assert response.status_code == 200, response.text
    return response.json()


def test_a_trace_without_a_port_is_not_reported_as_dropped(api: ApiHarness) -> None:
    """Before the fix a healthy TCP path with no port matched only the final deny-all rule and read "dropped by policy"."""
    journey = trace(api, "BASELINE", source="SIN-SW-01")
    assert journey["verdict"] == "indeterminate"
    assert journey["verdict_text"] == "The firewall decision depends on the destination port; give a port to evaluate it"
    firewall = next(hop for hop in journey["hops"] if hop.get("policy"))
    assert firewall["policy"] == {"rule_id": None, "name": "depends on the destination port", "action": "undetermined"}
    assert any("Give a port to see which rule applies" in note and "443" in note for note in journey["notes"])


@pytest.mark.parametrize("scenario, params, verdict, rule", [
    ("BASELINE", {"source": "SIN-SW-01", "port": 443}, "delivered", "FWR-DC1-0130"),
    ("BASELINE", {"source": "SIN-SW-01", "port": 22}, "dropped_by_policy", "FWR-DC1-9999"),
    ("BASELINE", {"source": "SIN-SW-01", "protocol": "icmp"}, "dropped_by_policy", "FWR-DC1-9999"),
    ("FIREWALL-BLOCKING", {"source": "10.20.10.100", "port": 443}, "dropped_by_policy", "FWR-DC1-0125"),
    ("WAN-FAILURE", {"source": "SIN-SW-01"}, "no_route", None),
])
def test_traces_with_enough_information_keep_their_verdict(api: ApiHarness, scenario: str, params: dict, verdict: str,
                                                           rule: str | None) -> None:
    journey = trace(api, scenario, **params)
    assert journey["verdict"] == verdict
    assert [hop["policy"]["rule_id"] for hop in journey["hops"] if hop.get("policy")] == ([rule] if rule else [])


def test_a_bad_trace_endpoint_names_the_parameter(api: ApiHarness) -> None:
    response = api.get("/observability/journey", params={"scenario_id": "BASELINE", "source": "SIN", "destination": "DC1-SRV-APP-01"})
    assert response.status_code == 422
    assert response.json()["error"]["message"] == "source must be a device identifier or an IPv4 address"
