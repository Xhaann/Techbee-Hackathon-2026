"""Checks answer the protocol that was asked about, follow-ups keep their subject, and unknown devices get a clear answer.

Regressions found by realistic conversations:
- "check BGP on BLR-RTR-01" reported that router's OSPF adjacency as the answer (it has no BGP session), "check OSPF on
  SIN-RTR-01" reported its BGP session, and "check the BGP sessions on CORE-RTR-01" counted OSPF sessions too.
- "check EIGRP on BLR-RTR-01" ran a device availability check instead; "check HSRP" was taken as an answer to a question.
- "and the switch?" / "what about the router?" were not understood; an unknown device ("check FOO-RTR-99 logs") got
  "I didn't follow that", and "check SIN-RTR-01 and NYC-SW-09 logs" silently dropped NYC-SW-09.
- "how many checks have you run?" counted only the last one; "who owns it?" said "assigned to no team"; the customer email
  read "internet access, business applications"; the change history listed its own "no changes" as a data gap.
"""
from pathlib import Path

import pytest

from app.conversation.intents import classify, unsupported_protocol
from app.conversation.entities import topology_index
from app.conversation.models import ConversationContext
from verification.api.helpers import ApiHarness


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


def tools(turn: dict) -> list[str]:
    return [f"{s['tool']}:{s['arguments'].get('device_id')}" for s in turn["execution"]["tools"] if s["status"] in ("executed", "failed")]


# ---------- protocols ----------

@pytest.mark.parametrize("scenario, message, expected, absent", [
    ("OSPF-ADJACENCY-FAILURE", "check BGP on BLR-RTR-01", "BLR-RTR-01 has no BGP sessions in the telemetry; its routing adjacencies are "
                                                         "OSPF with CORE-RTR-02 (stalled)", "adjacencies by state"),
    ("OSPF-ADJACENCY-FAILURE", "check OSPF on BLR-RTR-01", "OSPF on BLR-RTR-01: 1 stalled (CORE-RTR-02 stalled)", "BGP"),
    ("WAN-FAILURE", "check OSPF on SIN-RTR-01", "SIN-RTR-01 has no OSPF sessions in the telemetry; its routing adjacencies are BGP with "
                                               "CORE-RTR-01 (failed)", "adjacencies by state"),
    ("WAN-FAILURE", "check the bgp neighbours on SIN-RTR-01", "BGP on SIN-RTR-01: 1 failed (CORE-RTR-01 failed)", "OSPF"),
    ("OSPF-ADJACENCY-FAILURE", "check the BGP sessions on CORE-RTR-01", "BGP on CORE-RTR-01: 2 healthy", "OSPF"),
    ("OSPF-ADJACENCY-FAILURE", "check BGP and OSPF on CORE-RTR-02", "BGP and OSPF on CORE-RTR-02: 2 healthy, 1 stalled", None),
])
def test_a_routing_check_answers_for_the_protocol_asked(api: ApiHarness, scenario: str, message: str, expected: str,
                                                         absent: str | None) -> None:
    turn = say(api, conversation(api, scenario_id=scenario), message)
    assert [t.split(":")[0] for t in tools(turn)] == ["analyze_routing_adjacency"]
    assert expected in turn["response"]
    if absent:
        assert absent not in turn["response"].split(":", 1)[1]


def test_a_repeated_check_for_another_protocol_reuses_the_earlier_result(api: ApiHarness) -> None:
    cid = conversation(api, scenario_id="OSPF-ADJACENCY-FAILURE")
    first = say(api, cid, "check BGP on BLR-RTR-01")
    assert "has no BGP sessions" in first["response"]
    second = say(api, cid, "check OSPF on BLR-RTR-01")
    assert second["execution"]["tool_calls"] == 0 and "earlier check" in second["response"]
    assert "OSPF on BLR-RTR-01: 1 stalled" in second["response"]


@pytest.mark.parametrize("message, name", [("check EIGRP on BLR-RTR-01", "EIGRP"), ("check HSRP", "HSRP"), ("is IS-IS up?", "IS-IS"),
                                           ("check RIP on SIN-RTR-01", "RIP"), ("any MPLS problems?", "MPLS")])
def test_a_protocol_without_telemetry_runs_nothing_in_its_place(api: ApiHarness, message: str, name: str) -> None:
    cid = conversation(api, scenario_id="OSPF-ADJACENCY-FAILURE")
    say(api, cid, "Bengaluru users can't reach the ERP")
    turn = say(api, cid, message)
    assert turn["execution"]["diagnostic_tool_calls"] == 0 and tools(turn) == []
    assert turn["response"].startswith(f"There's no {name} data in the collected telemetry")


def test_protocol_names_in_other_senses_are_not_refused() -> None:
    assert unsupported_protocol("rip out the old cable") is None
    assert unsupported_protocol("what is EIGRP?") == "EIGRP"
    result = classify("what is EIGRP?", ConversationContext(scenario_id="WAN-FAILURE"), topology_index())
    assert result.intent.value == "knowledge" and result.unsupported_protocol is None


def test_protocol_engine_requests_still_need_approval(api: ApiHarness) -> None:
    cid = conversation(api, scenario_id="OSPF-ADJACENCY-FAILURE")
    say(api, cid, "Bengaluru users can't reach the ERP")
    turn = say(api, cid, "check the BGP routes")
    assert turn["intent"]["name"] == "protocol_check" and turn["execution"]["diagnostic_tool_calls"] == 0
    assert "Go ahead?" in turn["response"]


# ---------- follow-ups and unknown devices ----------

def test_follow_ups_keep_the_check_and_resolve_the_device(api: ApiHarness) -> None:
    cid = conversation(api, scenario_id="WAN-FAILURE")
    assert tools(say(api, cid, "check SIN-RTR-01 interfaces")) == ["get_interface_stats:SIN-RTR-01"]
    assert tools(say(api, cid, "and the switch?")) == ["get_interface_stats:SIN-SW-01"]
    router = say(api, cid, "what about the router?")
    assert router["execution"]["tool_calls"] == 0 and "SIN-RTR-01 (from the earlier check)" in router["response"]
    assert tools(say(api, cid, "same for BLR-RTR-01")) == ["get_interface_stats:BLR-RTR-01"]
    assert tools(say(api, cid, "and the switch at New York?")) == ["get_interface_stats:NYC-SW-01"]


def test_a_role_word_with_no_site_in_context_is_not_guessed(api: ApiHarness) -> None:
    cid = conversation(api, scenario_id="WAN-FAILURE")
    turn = say(api, cid, "and the switch?")
    assert turn["execution"]["diagnostic_tool_calls"] == 0


@pytest.mark.parametrize("message, expected", [
    ("what about FOO-RTR-99?", "I don't have a device called FOO-RTR-99 in the inventory, so I haven't checked anything."),
    ("check FOO-RTR-99 logs", "I don't have a device called FOO-RTR-99 in the inventory"),
    ("check sin-rtr-02 interfaces", "Did you mean SIN-RTR-01"),
    ("check NYC-SW-07 logs", "I don't have a device called NYC-SW-07 in the inventory, so I haven't checked anything. Did you mean "
                             "NYC-SW-01?"),
    ("check XYZ-QQ-55 logs", "XYZ isn't one of the sites, so I can't tell which devices you mean."),
])
def test_an_unknown_device_gets_a_clear_answer(api: ApiHarness, message: str, expected: str) -> None:
    turn = say(api, conversation(api, scenario_id="WAN-FAILURE"), message)
    assert turn["execution"]["diagnostic_tool_calls"] == 0 and expected in turn["response"]


def test_an_unknown_id_is_never_read_as_its_site_and_role(api: ApiHarness) -> None:
    turn = say(api, conversation(api, scenario_id="WAN-FAILURE"), "check NYC-SW-07 logs")
    assert tools(turn) == [] and "SIN-SW-01" not in turn["response"]


def test_suggestions_repeat_the_request_with_the_known_device(api: ApiHarness) -> None:
    turn = say(api, conversation(api, scenario_id="WAN-FAILURE"), "check sin-rtr-02 interfaces")
    assert "check SIN-RTR-01 interfaces" in [a["label"] for a in turn["suggested_actions"]]


def test_an_unknown_device_beside_a_known_one_is_named_not_dropped(api: ApiHarness) -> None:
    turn = say(api, conversation(api, scenario_id="WAN-FAILURE"), "check SIN-RTR-01 and NYC-SW-09 logs")
    assert tools(turn) == ["get_device_logs:SIN-RTR-01"]
    assert "I don't have a device called NYC-SW-09 in the inventory, so I skipped it." in turn["response"]


def test_identifiers_that_are_not_devices_are_not_called_unknown_devices(api: ApiHarness) -> None:
    context = ConversationContext(scenario_id="WAN-FAILURE")
    for text in ("is LNK-WAN-SIN down?", "check circuit WAN-SIN-0001", "what does FWR-DC1-0127 block?", "is SCN-01 related?"):
        assert classify(text, context, topology_index()).unknown_devices == []


# ---------- wording ----------

def test_status_counts_every_check(api: ApiHarness) -> None:
    cid = conversation(api, scenario_id="WAN-FAILURE")
    say(api, cid, "check SIN-RTR-01 interfaces")
    say(api, cid, "check SIN-SW-01 logs")
    assert "I've run 2 checks here so far, 2 read-only calls in all." in say(api, cid, "how many checks have you run so far?")["response"]


def test_incident_wording(api: ApiHarness) -> None:
    incident = api.diagnosed("OSPF-ADJACENCY-FAILURE")
    cid = conversation(api, incident_id=incident["incident_id"])
    assert say(api, cid, "who owns it?")["response"] == f"{incident['incident_id']} isn't assigned to a team or an owner yet."
    email = say(api, cid, "draft an email to the customer")["response"]
    assert "internet access and business applications such as ERP" in email


def test_an_empty_change_history_is_not_reported_as_a_data_gap(api: ApiHarness) -> None:
    cid = conversation(api, scenario_id="WAN-FAILURE")
    say(api, cid, "Singapore users lost access after last night's change")
    reply = say(api, cid, "what changed recently?")["response"]
    assert "no configuration, policy or rule changes recorded" in reply and "gap" not in reply


def test_site_corrections_apply_and_a_site_is_never_both(api: ApiHarness) -> None:
    cid = conversation(api, scenario_id="WAN-FAILURE")
    expected = [("Singapore and New York users can't reach the ERP", ["SIN", "NYC"], []),
                ("actually Singapore is fine", ["NYC"], ["SIN"]),
                ("sorry, Singapore is down too", ["NYC", "SIN"], []),
                ("New York is unaffected", ["SIN"], ["NYC"]),
                ("Actually, it's Bengaluru, not Singapore", ["BLR"], ["NYC", "SIN"])]
    for message, sites, unaffected in expected:
        context = say(api, cid, message)["context"]
        assert (context["site_ids"], context["unaffected_site_ids"]) == (sites, unaffected), message
        assert not set(context["site_ids"]) & set(context["unaffected_site_ids"])
