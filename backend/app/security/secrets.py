import logging
import re

REDACTED = "[redacted]"
# A value that looks like a credential rather than a word: it has a digit or a symbol ("Hunter2", "$1$ab", "P@ss").
# "password failures", "shared secret mismatch" or "community string" stay readable.
# The token stops at quotes, commas and semicolons, so in serialised JSON ("secret mismatch","next":..) it never runs on.
CREDENTIAL = r"(?=[^\s\"',;]*[0-9$!@#%^&*+/=_])[^\s\"',;]{4,}"
SECRET_PATTERN = re.compile(
    r"(sk-[A-Za-z0-9_-]{12,}"
    # name = value / name: value, also quoted as in JSON or YAML
    r"|\b(?:api[_-]?key|access[_-]?key|secret[_-]?key|client[_-]?secret|private[_-]?key|auth[_-]?token|password|passwd|passphrase"
    r"|pwd|secret|token|community|psk|pre[_-]?shared[_-]?key|key[_-]?string)\b[\"']?\s*[:=]\s*\S+"
    # network device configuration: "enable secret 5 $1$..", "username x password 0 cisco1", "snmp-server community PublicRW RO",
    # "ip ospf message-digest-key 1 md5 Key123", "tacacs-server key T@cacs1", "crypto isakmp key Psk2026 address ..", "key 7 0822.."
    rf"|\b(?:password|passwd|pwd|passphrase|secret|community|key-string|pre-shared-key|psk|authentication-key|md5)"
    rf"\s+(?:(?:is|was|of)\s+)?(?:[0-9]\s+)?[\"']?{CREDENTIAL}"
    r"|\bsnmp-server\s+community\s+\S+"
    r"|\b(?:tacacs-server|radius-server|isakmp)\s+key\s+(?:[0-9]\s+)?\S+"
    rf"|\bkey\s+[0-9]\s+{CREDENTIAL}"
    # a private key block: the header and the base64 body that follows it
    r"|-----BEGIN [A-Z ]*PRIVATE KEY-----(?:\s*[A-Za-z0-9+/=]{16,})*(?:\s*-----END [A-Z ]*PRIVATE KEY-----)?"
    r"|\bauthorization\s*:\s*(?:basic|bearer|token|digest)?\s*\S+"
    r"|\bbearer\s+[A-Za-z0-9._-]{12,}"
    r"|\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"
    r"|\b(?:gh[pousr]_[A-Za-z0-9]{20,}|xox[abprs]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{30,})"
    # user:password in a URL ("https://admin:pw@host"); the host stays readable
    r"|(?<=://)[^\s/:@]+:[^\s/@]+(?=@)"
    r"|\bAKIA[0-9A-Z]{16}\b)",
    re.IGNORECASE,
)


def contains_secret(text: str) -> bool:
    return bool(SECRET_PATTERN.search(text))


def redact_values(value: object) -> object:
    if isinstance(value, str):
        return redact(value)
    if isinstance(value, dict):
        return {key: redact_values(item) for key, item in value.items()}
    if isinstance(value, list):
        return [redact_values(item) for item in value]
    return value


def redact(text: str, known: tuple[str, ...] = ()) -> str:
    for value in known:
        if value:
            text = text.replace(value, REDACTED)
    return SECRET_PATTERN.sub(REDACTED, text)


PERCENT_ESCAPES = re.compile(r"(?:%[0-9A-Fa-f]{2})+")


def url_decoded(value: str) -> str:
    """A query string as typed ("password%3DHunter2+x" -> "password=Hunter2 x"), decoded here so this module stays free of
    network libraries."""
    return PERCENT_ESCAPES.sub(lambda m: bytes.fromhex(m.group(0).replace("%", "")).decode("utf-8", "replace"), value.replace("+", " "))


class RedactingLogFilter(logging.Filter):
    """Removes credentials from log records, including URL-encoded ones in an access log's query string ("?q=password%3D..")."""

    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.args, tuple) and record.args:
            record.args = tuple(self.clean(arg) for arg in record.args)
        elif isinstance(record.msg, str) and contains_secret(record.msg):
            record.msg = redact(record.msg)
        return True

    @staticmethod
    def clean(value: object) -> object:
        if not isinstance(value, str):
            return value
        decoded = url_decoded(value)
        return redact(decoded) if contains_secret(decoded) else value


def redacting_logger(name: str) -> logging.Logger:
    """A module logger whose records never carry a credential (filters apply where a record is created)."""
    logger = logging.getLogger(name)
    if not any(isinstance(existing, RedactingLogFilter) for existing in logger.filters):
        logger.addFilter(RedactingLogFilter())
    return logger


def install_log_redaction() -> None:
    """The server's access and error logs: request paths include query strings, which can carry typed text. Idempotent."""
    for name in ("uvicorn.access", "uvicorn.error"):
        redacting_logger(name)
