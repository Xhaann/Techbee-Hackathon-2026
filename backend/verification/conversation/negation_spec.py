"""What a report rules out stays ruled out, and replies read correctly.

Regressions found by realistic conversations and free-text reports:
- "Singapore is down but NYC is fine" marked Singapore unaffected (the "fine" window ran across "but" into the NYC clause),
  so a text-only diagnosis found no site at all; "Singapore is not working" read as "Singapore ... working".
- "actually it's Bengaluru, not Singapore" kept Singapore affected; "it's not DNS" and "DNS is fine" added DNS as an affected
  service and pointed the planner at the DNS server.
- "resolved" ("mark it as resolved", "it resolved itself") counted as DNS name resolution.
- "what's the status of this incident?" got a runbook, "who owns it?" wasn't understood, an id of another incident got a
  runbook, "is this a cyber attack?" was answered "No" before any security check ran, and "no, don't run anything yet"
  was taken as an answer to the open question.
- A root cause with a colon inside brackets lost its closing bracket, and "2 change record(s)" read "2 change record".
"""
from pathlib import Path

import pytest

from app.agent.session import SYMPTOM_TERMS, understand
from app.conversation.entities import extract, services_ruled_out, topology_index
from app.conversation.intents import classify
from app.conversation.models import ConversationContext
from app.conversation.plain import Namer, split_cause
from app.engine import DiagnosisEngine
from app.engine.planner import resolve_context
from app.engine.schema import DiagnosisRequest, FaultDomain
from app.network.repository import load_topology
from verification.api.helpers import ApiHarness

TOPOLOGY = load_topology()

SITES = [  # text, affected, unaffected
    ("Singapore is down but NYC is fine", {"SIN"}, {"NYC"}),
    ("Singapore is down and NYC is fine", {"SIN"}, {"NYC"}),
    ("Singapore is not working", {"SIN"}, set()),
    ("Singapore is not affected", set(), {"SIN"}),
    ("NYC and Singapore are unaffected", set(), {"NYC", "SIN"}),
    ("bangalore and singapore users report slow apps but new york is fine", {"BLR", "SIN"}, {"NYC"}),
    ("actually it's Bengaluru, not Singapore", {"BLR"}, {"SIN"}),
    ("Bengaluru rather than Singapore", {"BLR"}, {"SIN"}),
    ("everyone except Singapore", set(), {"SIN"}),
    ("Singapore users are offline while New York works normally", {"SIN"}, {"NYC"}),
    ("Singapore office lost all connectivity; New York is fine", {"SIN"}, {"NYC"}),
    ("Is Singapore fine?", {"SIN"}, set()),
    ("not only Singapore but also Bengaluru", {"SIN", "BLR"}, set()),
    ("Singapore and New York lost connectivity", {"SIN", "NYC"}, set()),
    ("Bengaluru is fine", set(), {"BLR"}),
]
SERVICES = [  # text, affected services, planner target role
    ("it's not DNS, name lookups work fine", set(), "application_server"),
    ("DNS is fine but users can't reach the ERP", {"application"}, "application_server"),
    ("DNS works but DHCP fails", {"dhcp"}, "dhcp_server"),
    ("DNS is not working", {"dns"}, "dns_server"),
    ("DNS isn't working", {"dns"}, "dns_server"),
    ("DNS is not the problem", set(), "application_server"),
    ("the DNS server is fine", set(), "application_server"),
    ("names are not resolving", {"dns"}, "dns_server"),
    ("Internal host names do not resolve", {"dns"}, "dns_server"),
    ("users cannot resolve internal hostnames", {"dns"}, "dns_server"),
    ("mark it as resolved", set(), "application_server"),
    ("the issue resolved itself after a reboot", set(), "application_server"),
    ("is DNS fine?", {"dns"}, "dns_server"),
    ("the internet is fine but the ERP is down", {"application"}, "application_server"),
    ("no DNS at the branch", {"dns"}, "dns_server"),
    ("users are not authenticating", {"authentication"}, "authentication_server"),
]


@pytest.mark.parametrize("text, affected, unaffected", SITES)
def test_conversation_sites_respect_contrast_and_negation(text: str, affected: set, unaffected: set) -> None:
    entities = extract(text)
    assert set(entities.site_ids) == affected
    assert set(entities.unaffected_site_ids) == unaffected


@pytest.mark.parametrize("text, affected, unaffected", SITES)
def test_planner_sites_respect_contrast_and_negation(text: str, affected: set, unaffected: set) -> None:
    assert set(resolve_context(DiagnosisRequest(scenario_id="WAN-FAILURE", description=text), TOPOLOGY).sites) == affected


@pytest.mark.parametrize("text, services, role", SERVICES)
def test_services_a_report_rules_out_are_not_affected(text: str, services: set, role: str) -> None:
    assert set(extract(text).services) == services
    assert set(understand(text, "WAN-FAILURE", TOPOLOGY).services) == services
    assert resolve_context(DiagnosisRequest(scenario_id="WAN-FAILURE", description=text), TOPOLOGY).target_role.value == role


def test_ruled_out_services_are_reported() -> None:
    assert services_ruled_out("it's not DNS, and the internet is fine") == ["dns", "internet"]
    assert services_ruled_out("DNS is not working") == []


def test_symptom_phrases_stop_at_a_conjunction() -> None:
    found = [m.group(0) for m in SYMPTOM_TERMS.finditer("users report slow apps but new york is fine; they can't reach the ERP and email")]
    assert found == ["slow apps", "can't reach the ERP"]


def test_a_text_only_report_with_a_contrast_is_diagnosed() -> None:
    diagnosis = DiagnosisEngine().diagnose(DiagnosisRequest(scenario_id="WAN-FAILURE", description="Singapore is down but NYC is fine"))
    assert diagnosis.incident.site_ids == ["SIN"]
    assert diagnosis.fault.fault_domain == FaultDomain.WAN_ISP


def test_summaries_name_the_domain_in_words() -> None:
    diagnosis = DiagnosisEngine().diagnose(DiagnosisRequest(scenario_id="WAN-FAILURE", description="Singapore office down", site_ids=["SIN"]))
    assert diagnosis.explanation.summary.startswith("Probable WAN/ISP fault: ")
    assert diagnosis.escalation.reason.startswith("Probable WAN/ISP fault: ")


# ---------- wording ----------

def test_a_colon_inside_brackets_does_not_split_the_cause() -> None:
    cause = "Routing adjacency failure between BLR-RTR-01 and CORE-RTR-02 (Database description exchange stalled: interface MTU mismatch)"
    assert split_cause(cause) == (cause, None)
    assert split_cause("LNK-WAN-NYC (Carrier A) is degraded: sustained loss") == ("LNK-WAN-NYC (Carrier A) is degraded", "sustained loss")
    assert split_cause("LNK-WAN-NYC dropped at 09:00:00 and recovered") == ("LNK-WAN-NYC dropped at 09:00:00 and recovered", None)
    worded = Namer(topology_index()).cause(cause)
    assert worded.count("(") == worded.count(")")


def test_plural_markers_follow_the_count() -> None:
    namer = Namer(topology_index())
    assert "2 configuration change records" in namer.words("2 configuration change record(s) on NYC-SW-01 between 08:55:00 and 08:55:12 UTC")
    assert "1 configuration change record " in namer.words("1 configuration change record(s) on NYC-SW-01 between 08:55:00 and 08:56:00 UTC")


# ---------- intents ----------

BOUND = ConversationContext(incident_id="INC-20261128-0001", scenario_id="OSPF-ADJACENCY-FAILURE", site_ids=["BLR"])
FREE = ConversationContext(scenario_id="WAN-FAILURE")


@pytest.mark.parametrize("context, text, intent, extra", [
    (FREE, "mark it as resolved", "human_action", {"human_action": "verify"}),
    (FREE, "mark the ticket as fixed", "human_action", {"human_action": "verify"}),
    (FREE, "mark it closed", "human_action", {"human_action": "close"}),
    (BOUND, "what's the status of this incident?", "status", {}),
    (BOUND, "what is the status?", "status", {}),
    (BOUND, "who owns it?", "incident_query", {}),
    (BOUND, "tell me about INC-20260101-0001", "incident_query", {}),
    (FREE, "no, don't run anything yet", "decline", {}),
    (FREE, "not yet", "decline", {}),
    (FREE, "what is OSPF?", "knowledge", {}),
    (FREE, "don't check DNS, check SIN-RTR-01", "targeted_diagnostic", {}),
])
def test_intents(context: ConversationContext, text: str, intent: str, extra: dict) -> None:
    result = classify(text, context, topology_index())
    assert result.intent.value == intent
    for key, value in extra.items():
        assert getattr(result, key) == value


# ---------- whole conversations ----------

@pytest.fixture
def api(tmp_path: Path) -> ApiHarness:
    return ApiHarness(tmp_path)


def conversation(api: ApiHarness, **body) -> str:
    created = api.post("/conversations", {"mode": "rule_based", **body}, as_="operator")
    assert created.status_code == 201, created.text
    return created.json()["conversation_id"]


def say(api: ApiHarness, cid: str, text: str) -> dict:
    response = api.post(f"/conversations/{cid}/messages", {"content": text}, as_="operator")
    assert response.status_code == 200, response.text
    return response.json()


def test_a_correction_and_a_ruled_out_service_shape_the_diagnosis(api: ApiHarness) -> None:
    cid = conversation(api, scenario_id="WAN-FAILURE")
    say(api, cid, "Users in Singapore can't reach the ERP")
    turn = say(api, cid, "actually it's Bengaluru, not Singapore")
    assert turn["context"]["site_ids"] == ["BLR"] and turn["context"]["unaffected_site_ids"] == ["SIN"]
    turn = say(api, cid, "it's not DNS, name lookups work fine")
    assert turn["intent"]["name"] == "clarification" and "didn't follow" not in turn["response"]
    assert "dns" not in turn["context"]["services"]
    turn = say(api, cid, "run the diagnosis")
    arguments = [step["arguments"] for step in turn["execution"]["tools"]]
    assert all(a.get("site_id") != "SIN" and "SIN" not in str(a.get("source", "")) for a in arguments)
    assert not any(a.get("destination", "").startswith("DC1-SRV-DNS") for a in arguments)


def test_a_hold_without_an_offer_keeps_the_open_question(api: ApiHarness) -> None:
    cid = conversation(api, scenario_id="PACKET-LOSS")
    say(api, cid, "NYC voice calls are choppy")
    turn = say(api, cid, "no, don't run anything yet")
    assert turn["intent"]["name"] == "decline" and turn["execution"]["diagnostic_tool_calls"] == 0
    assert "won't run" in turn["response"]
    turn = say(api, cid, "go ahead")
    assert turn["intent"]["name"] == "clarification" and turn["execution"]["diagnostic_tool_calls"] == 0


def test_incident_questions_are_answered_about_the_incident(api: ApiHarness) -> None:
    incident = api.diagnosed("OSPF-ADJACENCY-FAILURE")
    cid = conversation(api, incident_id=incident["incident_id"])
    status = say(api, cid, "what's the status of this incident?")
    assert f"{incident['incident_id']} is diagnosed" in status["response"] and "guide" not in status["response"]
    assert "assigned to" in say(api, cid, "who owns it?")["response"]
    other = say(api, cid, "tell me about INC-20260101-0001")
    assert "can only answer about that one" in other["response"] and "INC-20260101-0001" not in other["response"]
    explained = say(api, cid, "explain the current diagnosis")["response"]
    assert explained.count("(") == explained.count(")")


def test_an_attack_question_is_not_answered_no_before_a_security_check(api: ApiHarness) -> None:
    cid = conversation(api, scenario_id="DNS-RESOLUTION-FAILURE")
    turn = say(api, cid, "is this a cyber attack?")
    assert turn["execution"]["diagnostic_tool_calls"] == 0
    assert turn["response"].startswith("I can't tell yet") and "neither confirmed nor ruled out" in turn["response"]
    incident = api.diagnosed("WAN-FAILURE")
    cid = conversation(api, incident_id=incident["incident_id"])
    turn = say(api, cid, "is this a cyber attack?")
    assert turn["response"].startswith("Nothing I've collected points to an attack, but no security check has run here")
