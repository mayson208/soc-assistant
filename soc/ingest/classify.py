"""Turn sshd message text into an event_type and pull out the user and IP.

The checks run in order and the first match wins, so
"Failed password for invalid user bob" is an auth_fail (not invalid_user).
"""

from __future__ import annotations

import re

from soc.ingest.events import clean_ip

# Where an IP address can appear in sshd messages, most specific first.
_IP_PATTERNS = [
    re.compile(r"\bfrom (\S+)"),                         # "from 1.2.3.4 port 22", "from 1.2.3.4: 11: Bye"
    re.compile(r"\bclosed by (\S+)"),                    # "Connection closed by 1.2.3.4 [preauth]"
    re.compile(r"\brhost=(\S+)"),                         # pam_unix "... rhost=1.2.3.4"
    re.compile(r"\[(\S+)\]"),                             # "reverse mapping ... [1.2.3.4] failed"
]

# Where a user name can appear, most specific first.
# A user name can start with a space ("Invalid user  0101 from ..." is the name " 0101"), so the
# leading whitespace is part of the captured name: dropping it lost those names entirely.
_USER_PATTERNS = [
    re.compile(r"\bfor invalid user (\s*\S*) from "),      # Failed password for invalid user bob from ...
    re.compile(r"\b(?:Failed|Accepted) \S+ for (\s*\S*) from "),  # Failed/Accepted password for bob from ...
    re.compile(r"\bInvalid user (\s*\S*) from "),          # Invalid user bob from ...
    re.compile(r"\binvalid user (\S+)"),                  # input_userauth_request: invalid user bob [preauth]
    re.compile(r"\buser=(\S+)"),                          # pam_unix ... user=root
    re.compile(r"authentication failures for (?:invalid user )?(\S+)"),  # Too many authentication failures for root
]


# "message repeated 5 times: [ Failed password ...]": one line that stands for 5.
_REPEAT_RE = re.compile(r"\bmessage repeated (\d+) times\b")

# Lines ending in "[preauth]" that mean the client went away before logging in.
_PREAUTH_DISCONNECT_WORDS = ("disconnect", "closed", "read from socket failed: connection reset by peer")


def classify_message(message: str) -> str:
    """Return the event_type for an sshd message.

    auth_success       - "Accepted password" / "Accepted publickey"
    auth_fail          - "Failed password"
    invalid_user       - "Invalid user"
    max_auth_exceeded  - "Disconnecting: Too many authentication failures" (the client used up
                         its tries; evidence of brute force, but never counted as extra failures)
    preauth_disconnect - a "[preauth]" line about a disconnect, a closed connection or
                         "Read from socket failed: Connection reset by peer"
    other              - anything else
    """
    if "Accepted password" in message or "Accepted publickey" in message:
        return "auth_success"
    if "Failed password" in message:
        return "auth_fail"
    if "Too many authentication failures" in message:
        return "max_auth_exceeded"
    if "Invalid user" in message:
        return "invalid_user"
    if "[preauth]" in message:
        lowered = message.lower()
        if any(word in lowered for word in _PREAUTH_DISCONNECT_WORDS):
            return "preauth_disconnect"
    return "other"


def extract_ip(message: str) -> str | None:
    """Return the first valid IP address found in the message, or None."""
    for pattern in _IP_PATTERNS:
        for match in pattern.finditer(message):
            token = match.group(1)
            # Try the token as-is first (IPv6 can end in ':'), then without trailing punctuation.
            ip = clean_ip(token) or clean_ip(token.rstrip(":,;"))
            if ip:
                return ip
    return None


def extract_user(message: str) -> str | None:
    """Return the user name mentioned in the message, or None.

    The name is stored exactly as the log has it, including a leading space
    (sshd really does log ``Invalid user  0101 from ...``). Only a name that is
    empty or nothing but whitespace becomes None.
    """
    for pattern in _USER_PATTERNS:
        match = pattern.search(message)
        if match:
            name = match.group(1)
            return name if name.strip() else None  # "Invalid user  from" has no name
    return None


def extract_repeat_count(message: str) -> int:
    """How many events one line stands for: N for "message repeated N times", else 1."""
    match = _REPEAT_RE.search(message)
    if match and int(match.group(1)) >= 1:
        return int(match.group(1))
    return 1
