"""Timeline questions use the time asked for, comparisons compare sites, and unknown devices are only matched within their site.

Regressions found in conversation:
- "what happened at 9am?" read the whole 40-minute window; "between 9:00 and 9:05" and "at 3pm" reused that same answer,
  although 15:00 is outside the data.
- "what's different between the two sites?" answered with a runbook; "compare Singapore and Bengaluru" with a scope question.
- "check LON-RTR-05 logs" suggested routers in Singapore and New York.
"""
from datetime import datetime, timezone
from pathlib import Path

import pytest

from app.conversation.intents import requested_time
from verification.api.helpers import ApiHarness

DAY = datetime(2026, 3, 3, 8, 40, tzinfo=timezone.utc)


@pytest.fixture
def api(tmp_path: Path) -> ApiHarness:
    return ApiHarness(tmp_path)


def conversation(api: ApiHarness, **body) -> str:
    return api.post("/conversations", {"mode": "rule_based", **body}, as_="operator").json()["conversation_id"]


def say(api: ApiHarness, cid: str, text: str) -> dict:
    response = api.post(f"/conversations/{cid}/messages", {"content": text}, as_="operator")
    assert response.status_code == 200, response.text
    return response.json()


def timeline_calls(turn: dict) -> list[dict]:
    return [s["arguments"] for s in turn["execution"]["tools"] if s["tool"] == "get_event_timeline" and s["status"] == "executed"]


# ---------- time ----------

@pytest.mark.parametrize("text, start, end", [
    ("what happened at 9am?", "08:50", "09:10"), ("between 9:00 and 9:05", "09:00", "09:05"), ("around 08:55 UTC", "08:45", "09:05"),
    ("at 12pm", "11:50", "12:10"), ("since 9", "09:00", None), ("before 9:10", None, "09:10"),
])
def test_requested_times_are_read_in_utc(text: str, start: str | None, end: str | None) -> None:
    found = requested_time(text, DAY)
    assert (f"{found[0]:%H:%M}" if found[0] else None, f"{found[1]:%H:%M}" if found[1] else None) == (start, end)


@pytest.mark.parametrize("text", ["check SIN-RTR-01 routing", "what happened?", "2 sites are down"])
def test_numbers_that_are_not_times_are_ignored(text: str) -> None:
    assert requested_time(text, DAY) is None


def test_a_time_question_reads_that_window(api: ApiHarness) -> None:
    cid = conversation(api, scenario_id="WAN-FAILURE")
    say(api, cid, "Singapore users can't reach anything")
    turn = say(api, cid, "what happened at 9am?")
    assert timeline_calls(turn) == [{"site_id": "SIN", "start": "2026-03-03T08:50:00Z", "end": "2026-03-03T09:10:00Z", "limit": 50}]
    assert "between 08:50 and 09:10 UTC on 3 Mar there were" in turn["response"]
    assert "09:00:00 SIN-RTR-01 carrier loss on Gi0/0/0" in turn["response"]
    narrower = say(api, cid, "what happened between 9:00 and 9:05?")
    assert timeline_calls(narrower)[0]["start"] == "2026-03-03T09:00:00Z" and "earlier check" not in narrower["response"]


def test_a_time_outside_the_data_is_said_not_guessed(api: ApiHarness) -> None:
    cid = conversation(api, scenario_id="WAN-FAILURE")
    say(api, cid, "Singapore users can't reach anything")
    turn = say(api, cid, "what happened at 3pm?")
    assert turn["execution"]["diagnostic_tool_calls"] == 0
    assert turn["response"].startswith("The telemetry for this incident covers 08:40 to 09:20 UTC on 3 Mar, so nothing is recorded at 15:00 UTC")
    answer = say(api, cid, "9:05")
    assert timeline_calls(answer)[0]["start"] == "2026-03-03T08:55:00Z"


def test_another_time_zone_is_not_converted(api: ApiHarness) -> None:
    cid = conversation(api, scenario_id="WAN-FAILURE")
    say(api, cid, "Singapore users can't reach anything")
    turn = say(api, cid, "what happened at 9am EST?")
    assert turn["execution"]["diagnostic_tool_calls"] == 0 and "what time is that in UTC?" in turn["response"]


# ---------- comparisons ----------

def test_two_sites_are_compared_from_what_was_checked(api: ApiHarness) -> None:
    cid = conversation(api, scenario_id="PACKET-LOSS")
    say(api, cid, "bangalore and singapore users report slow apps but new york is fine")
    say(api, cid, "check packet loss at blr")
    turn = say(api, cid, "what's different between the two sites?")
    assert turn["execution"]["diagnostic_tool_calls"] == 0 and "runbook" not in turn["response"].lower()
    assert "- Bengaluru Branch: Packet loss analysis on BLR-RTR-01" in turn["response"]
    assert "- Singapore Branch: nothing checked yet" in turn["response"]
    assert turn["context"]["pending_action"]["kind"] == "plan"
    assert turn["context"]["pending_action"]["calls"][0]["arguments"]["device_id"] == "SIN-RTR-01"
    ran = say(api, cid, "yes")
    assert [s["tool"] for s in ran["execution"]["tools"] if s["status"] == "executed"] == ["analyze_packet_loss"]
    again = say(api, cid, "compare Singapore and Bengaluru")
    assert "Packet loss analysis on SIN-RTR-01" in again["response"] and "Packet loss analysis on BLR-RTR-01" in again["response"]
    assert again["context"]["pending_action"] is None and "Go ahead?" not in again["response"]


def test_a_comparison_with_nothing_checked_offers_checks_first(api: ApiHarness) -> None:
    cid = conversation(api, scenario_id="WAN-FAILURE")
    turn = say(api, cid, "compare Singapore and New York")
    assert turn["execution"]["diagnostic_tool_calls"] == 0
    assert turn["response"].startswith("I haven't checked Singapore Branch or New York Branch yet")
    assert [c["tool"] for c in turn["context"]["pending_action"]["calls"]] == ["analyze_path_health", "analyze_path_health"]


def test_a_site_wide_check_is_offered_for_the_other_site_by_name(api: ApiHarness) -> None:
    cid = conversation(api, scenario_id="WAN-FAILURE")
    say(api, cid, "Singapore users can't reach anything")
    say(api, cid, "what happened at 9am?")
    turn = say(api, cid, "compare Singapore and New York")
    assert "- Singapore Branch: Event timeline on SIN: between 08:50 and 09:10 UTC" in turn["response"]
    assert "I can run event timeline for New York Branch so the two can be compared" in turn["response"]
    assert "None" not in turn["response"]
    assert turn["context"]["pending_action"]["calls"][0]["arguments"]["site_id"] == "NYC"


def test_an_unclear_comparison_asks_which_sites(api: ApiHarness) -> None:
    cid = conversation(api, scenario_id="PACKET-LOSS")
    say(api, cid, "NYC voice calls are choppy")
    turn = say(api, cid, "what's different between the two sites?")
    assert turn["response"].startswith("Which two sites should I compare?") and turn["execution"]["diagnostic_tool_calls"] == 0


def test_a_protocol_comparison_stays_a_knowledge_answer(api: ApiHarness) -> None:
    turn = say(api, conversation(api, scenario_id="WAN-FAILURE"), "what's the difference between OSPF and BGP?")
    assert turn["intent"]["name"] == "knowledge" and "link-state" in turn["response"]


# ---------- unknown devices ----------

@pytest.mark.parametrize("message, absent", [("check LON-RTR-05 logs", ("SIN-", "NYC-", "Did you mean")),
                                             ("check XYZ-RTR-01 logs", ("SIN-", "NYC-", "Did you mean"))])
def test_no_suggestions_without_an_identified_site(api: ApiHarness, message: str, absent: tuple[str, ...]) -> None:
    turn = say(api, conversation(api, scenario_id="WAN-FAILURE"), message)
    assert "isn't one of the sites" in turn["response"] and not turn["suggested_actions"]
    assert not any(text in turn["response"].split("The sites are")[0] for text in absent)


def test_suggestions_stay_within_the_site_the_user_named(api: ApiHarness) -> None:
    turn = say(api, conversation(api, scenario_id="WAN-FAILURE"), "check the London router LON-RTR-05")
    reply = turn["response"]
    assert "The devices at London Core Network are CORE-FW-01, CORE-RTR-01, CORE-RTR-02 and CORE-SW-01." in reply
    assert not any(other in reply for other in ("SIN-", "NYC-", "BLR-", "DC1-"))


def test_suggestions_stay_within_the_device_ids_site(api: ApiHarness) -> None:
    turn = say(api, conversation(api, scenario_id="WAN-FAILURE"), "check NYC-SW-07 logs")
    assert "Did you mean NYC-SW-01?" in turn["response"] and [a["label"] for a in turn["suggested_actions"]] == ["check NYC-SW-01 logs"]
