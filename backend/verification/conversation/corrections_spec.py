"""A site mentioned both ways in one message ends up as the last plain statement says, and a qualified "fine" is not fine.

Regressions found with single-message corrections:
- "NYC and Singapore are down; NYC is fine" kept NYC affected (any complaint won over a later correction), in the
  conversation and in the rule-based planner alike.
- "the Bengaluru backup VPN up but failing its probe" (SCN-06), "Singapore is up but slow" and "Bengaluru is fine except for
  the ERP" read as fine, because what followed the "fine" word was ignored.
- The planner did not recognise "are fine" ("Singapore and the other offices are fine").
A later loose "fine" that describes something else ("...Bengaluru Other offices fine", P3-MCAST) never corrects a complaint.
"""
from pathlib import Path

import pytest

from app.conversation.entities import extract
from app.engine.planner import resolve_context
from app.engine.schema import DiagnosisRequest
from app.network.repository import load_topology
from verification.api.helpers import ApiHarness

TOPOLOGY = load_topology()
CASES = [  # text, affected, unaffected
    ("NYC and Singapore are down; NYC is fine", {"SIN"}, {"NYC"}),
    ("Singapore is down. Actually Singapore is fine now.", set(), {"SIN"}),
    ("Singapore users can't reach the ERP. Sorry, Singapore is unaffected, it's Bengaluru.", {"BLR"}, {"SIN"}),
    ("New York and Singapore lost access, but New York works normally again", {"SIN"}, {"NYC"}),
    ("Singapore users are down, actually it's Bengaluru, not Singapore", {"BLR"}, {"SIN"}),
    ("Singapore is fine. Correction: Singapore users can't log in.", {"SIN"}, set()),
    # legitimate wording that must not read as "fine"
    ("Monitoring shows the New York backup VPN down and the Bengaluru backup VPN up but failing its probe", {"NYC", "BLR"}, set()),
    ("The all-hands video plays in New York and Singapore but Bengaluru viewers see nothing. All-hands video blank in Bengaluru "
     "Other offices fine Unicast apps fine", {"NYC", "SIN", "BLR"}, set()),
    ("Singapore is up but slow", {"SIN"}, set()),
    ("Bengaluru is fine except for the ERP", {"BLR"}, set()),
    ("Is Singapore fine? Singapore users say no", {"SIN"}, set()),
    ("Singapore and the other offices are fine", set(), {"SIN"}),
    ("Singapore is down and NYC is fine", {"SIN"}, {"NYC"}),
]


@pytest.mark.parametrize("text, affected, unaffected", CASES)
def test_conversation_reads_the_last_plain_statement(text: str, affected: set, unaffected: set) -> None:
    entities = extract(text)
    assert (set(entities.site_ids), set(entities.unaffected_site_ids)) == (affected, unaffected)


@pytest.mark.parametrize("text, affected, unaffected", CASES)
def test_planner_reads_the_last_plain_statement(text: str, affected: set, unaffected: set) -> None:
    assert set(resolve_context(DiagnosisRequest(scenario_id="WAN-FAILURE", description=text), TOPOLOGY).sites) == affected


def test_a_corrected_site_is_never_both() -> None:
    for text, _, _ in CASES:
        entities = extract(text)
        assert not set(entities.site_ids) & set(entities.unaffected_site_ids), text


def test_a_correction_in_one_message_shapes_the_diagnosis(tmp_path: Path) -> None:
    api = ApiHarness(tmp_path)
    cid = api.post("/conversations", {"scenario_id": "WAN-FAILURE", "mode": "rule_based"}, as_="operator").json()["conversation_id"]
    turn = api.post(f"/conversations/{cid}/messages", {"content": "NYC and Singapore users are down; NYC is fine actually"},
                    as_="operator").json()
    assert turn["context"]["site_ids"] == ["SIN"] and turn["context"]["unaffected_site_ids"] == ["NYC"]
    turn = api.post(f"/conversations/{cid}/messages", {"content": "run the diagnosis"}, as_="operator").json()
    arguments = [step["arguments"] for step in turn["execution"]["tools"]]
    assert arguments and not any("NYC" in str(value) for args in arguments for value in args.values())
