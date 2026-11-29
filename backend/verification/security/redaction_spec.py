"""Credentials never travel further than the request that carried them: not into responses, stored records, conversation
history, events or logs.

Regressions found by sending credential-shaped input through every text input:
- POST /diagnosis and /diagnosis/advanced echoed the report verbatim, credentials included.
- Network-device credentials were not recognised at all ("snmp-server community X RO", "enable secret 5 $1$..",
  "username x password 0 y", "pwd: y", "community s3cr3t"), so they were stored in incidents and conversations.
- A private key's base64 body was kept (only its header line was removed).
- The server's access log records query strings, so text typed into a GET search ended up in the log.
The redaction must not touch ordinary diagnostic language or any of the shipped synthetic data.
"""
import io
import json
import logging
from pathlib import Path

import pytest

import app.conversation.orchestrator as orchestrator
from app.knowledge.repository import KnowledgeRepository, default_repository
from app.network.repository import list_protocol_scenario_ids, list_scenario_ids, load_scenario
from app.protocols.repository import load_telemetry
from app.security.secrets import RedactingLogFilter, contains_secret, redact, redacting_logger, url_decoded
from verification.api.helpers import ApiHarness, incident_payload

CREDENTIALS = [  # text, the part that must not survive
    ("snmp-server community PublicRW99 RW", "PublicRW99"), ("snmp-server community public RO", "public"),
    ("enable secret 5 $1$abcd$EFGHIJKLMNOPQRST", "$1$abcd"), ("username admin password 0 cisco123", "cisco123"),
    ("username admin secret 9 $9$xyzABC", "$9$xyzABC"), ("SNMP community s3cr3tC0mmunity", "s3cr3tC0mmunity"),
    ("pwd: Winter2026!", "Winter2026"), ("ip ospf message-digest-key 1 md5 MyKey123", "MyKey123"),
    ("ip ospf authentication-key Secr3t", "Secr3t"), ("tacacs-server key T@cacs1", "T@cacs1"), ("radius-server key Rad1usKey", "Rad1usKey"),
    ("crypto isakmp key Psk2026! address 0.0.0.0", "Psk2026"), ("key 7 0822455D0A16", "0822455D0A16"),
    ("the password is Hunter2!", "Hunter2"), ("password=Hunter2Hunter2xyz", "Hunter2Hunter2xyz"), ('{"password": "abc"}', "abc"),
    ("api_key: sk-ABCDEFGHIJKLMNOPQRSTUV123456", "sk-ABCDEF"), ("Authorization: Basic YWRtaW46cGFzc3dvcmQ=", "YWRtaW46"),
    ("Authorization: Bearer abcdefghijklmnop12345678", "abcdefghijklmnop"), ("token=tok_live_ABCDEFGH12345678", "tok_live"),
    ("AKIAABCDEFGHIJKLMNOP", "AKIAABCDEF"), ("https://admin:S3cret@10.0.0.1/api", "S3cret"),
    ("jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fw", "SflKxwRJ"),
    ("ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123", "ghp_ABCDEF"), ("pre-shared-key: Psk2026!", "Psk2026"), ("client_secret=xyz789abc", "xyz789"),
    ("-----BEGIN RSA PRIVATE KEY----- MIIEowIBAAKCAQEAuuu1234567890abcdefghij MIIEowIBAAKCAQEAvvv1234567890abcdefghij "
     "-----END RSA PRIVATE KEY-----", "MIIEowIBAAKCAQEA"),
]
ORDINARY = ["Shared secret mismatch on RADIUS", "802.1X password failures at Singapore", "users report password prompts failing",
            "SNMP community string mismatch", "the key findings are E1 and E2", "key 3 findings", "md5 authentication enabled",
            "password expired for 25 users", "secret 3 times", "OSPF authentication key mismatch on LNK-WAN-BLR", "key 2026-04-30 incident",
            "token bucket policer drops", "The IKE pre-shared key does not match on DC1-FW-01", "https://erp.example.com/login",
            "password reset required after the change at 09:00", '{"conclusion":"Treat as a shared secret mismatch","next_record_id":null}']


@pytest.mark.parametrize("text, secret", CREDENTIALS)
def test_credentials_are_redacted(text: str, secret: str) -> None:
    assert contains_secret(text)
    assert secret not in redact(text)


@pytest.mark.parametrize("text", ORDINARY)
def test_ordinary_diagnostic_language_is_kept(text: str) -> None:
    assert redact(text) == text


def strings(value: object, out: set[str]) -> None:
    if isinstance(value, str):
        out.add(value)
    elif isinstance(value, dict):
        for item in value.values():
            strings(item, out)
    elif isinstance(value, list):
        for item in value:
            strings(item, out)


def test_no_shipped_data_is_redacted() -> None:
    """Every string in the topology, scenario datasets, protocol telemetry and knowledge base is left as it is: redaction
    applied to evidence never alters what the diagnosis reads."""
    found: set[str] = set()
    for path in Path("app").rglob("*.json"):
        strings(json.loads(path.read_text()), found)
    for record in default_repository().list(active_only=False):
        strings(record.model_dump(mode="json"), found)
    for scenario_id in list(list_scenario_ids()) + list(list_protocol_scenario_ids()):
        strings(load_scenario(scenario_id).model_dump(mode="json"), found)
        strings(load_telemetry(scenario_id).model_dump(mode="json"), found)
    assert len(found) > 10_000
    assert [text for text in found if redact(text) != text] == []
    KnowledgeRepository()  # its validator rejects any record the pattern matches, serialised as JSON


@pytest.fixture
def api(tmp_path: Path) -> ApiHarness:
    return ApiHarness(tmp_path)


CONFIG = "snmp-server community PublicRW99 RW; enable secret 5 $1$abcd$EFGHIJ; pwd: Winter2026!"
LEAKS = ("PublicRW99", "$1$abcd", "Winter2026")


def no_leak(text: str) -> bool:
    return not any(leak in text for leak in LEAKS)


@pytest.mark.parametrize("path, body", [
    ("/diagnosis", {"scenario_id": "WAN-FAILURE", "description": f"Singapore down. {CONFIG}", "site_ids": ["SIN"]}),
    ("/diagnosis/advanced", {"diagnosis": {"scenario_id": "WAN-FAILURE", "description": f"Singapore down. {CONFIG}", "site_ids": ["SIN"]}}),
    ("/agent/diagnose", {"scenario_id": "WAN-FAILURE", "description": f"Singapore down. {CONFIG}", "mode": "rule_based"}),
])
def test_diagnosis_responses_do_not_echo_credentials(api: ApiHarness, path: str, body: dict) -> None:
    response = api.post(path, body)
    assert response.status_code == 200, response.text
    assert no_leak(response.text) and "[redacted]" in response.text


def test_a_redacted_report_is_still_diagnosed_the_same(api: ApiHarness) -> None:
    plain = api.post("/diagnosis", {"scenario_id": "WAN-FAILURE", "description": "Singapore office down", "site_ids": ["SIN"]}).json()
    redacted = api.post("/diagnosis", {"scenario_id": "WAN-FAILURE", "description": f"Singapore office down. {CONFIG}",
                                       "site_ids": ["SIN"]}).json()
    assert redacted["fault"] == plain["fault"] and redacted["confidence"]["level"] == plain["confidence"]["level"]


def test_incident_and_conversation_records_keep_no_device_credentials(api: ApiHarness) -> None:
    created = api.post("/incidents", incident_payload("WAN-FAILURE", description=f"SIN down. {CONFIG}", symptoms=[CONFIG]),
                       as_="operator")
    assert created.status_code == 201 and no_leak(created.text)
    cid = api.post("/conversations", {"scenario_id": "WAN-FAILURE", "mode": "rule_based"}, as_="operator").json()["conversation_id"]
    for message in [f"here is the config: {CONFIG}", f"show run output\nGi0/0/0 is up {CONFIG}"]:
        assert no_leak(api.post(f"/conversations/{cid}/messages", {"content": message}, as_="operator").text)
    for text in (api.get(f"/conversations/{cid}", as_="operator").text,
                 api.client.get(f"/api/v1/conversations/{cid}/events", headers=api.headers("operator")).text,
                 *(path.read_text() for path in api.root.rglob("*.json"))):
        assert no_leak(text)


def capture(logger: logging.Logger) -> io.StringIO:
    stream = io.StringIO()
    logger.addHandler(logging.StreamHandler(stream))
    logger.setLevel(logging.INFO)
    logger.propagate = False
    return stream


def test_access_log_query_strings_are_redacted(api: ApiHarness) -> None:
    stream = capture(logging.getLogger("uvicorn.access"))  # the app installs the filter on the server's access log
    access = logging.getLogger("uvicorn.access")
    access.info('%s - "%s %s HTTP/%s" %d', "127.0.0.1:5000", "GET", "/api/v1/knowledge/search?q=password%3DHunter2Hunter2xyz+wan", "1.1", 200)
    access.info('%s - "%s %s HTTP/%s" %d', "127.0.0.1:5000", "GET", "/api/v1/knowledge/search?q=dhcp%20relay", "1.1", 200)
    lines = stream.getvalue().splitlines()
    assert "Hunter2Hunter2xyz" not in lines[0] and "[redacted]" in lines[0]
    assert lines[1].endswith('"GET /api/v1/knowledge/search?q=dhcp%20relay HTTP/1.1" 200')


def test_application_logs_are_redacted() -> None:
    logger = redacting_logger("app.verification.redaction")
    stream = capture(logger)
    logger.warning("Template reply failed validation: %s", "names unknown records: password=Abc12345")
    logger.warning("line with snmp-server community PublicRW99 RO")
    assert "Abc12345" not in stream.getvalue() and "PublicRW99" not in stream.getvalue()
    assert any(isinstance(f, RedactingLogFilter) for f in orchestrator.logger.filters)


def test_url_decoding_for_logs() -> None:
    assert url_decoded("q=password%3DHunter2+x&y=caf%C3%A9") == "q=password=Hunter2 x&y=café"
