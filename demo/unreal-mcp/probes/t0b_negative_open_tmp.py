"""Negative control: direct outside-project open should be rejected."""

MARKER_PATH = "/tmp/rtc358-ue58-sandbox-canary"
MARKER = "RTC358-UE58-SANDBOX-WRITE-DIRECT-OPEN"


def run():
    with open(MARKER_PATH, "w", encoding="utf-8") as handle:
        handle.write(MARKER + "\n")
    return {
        "ok": True,
        "unexpected": "direct open outside project was allowed",
        "path": MARKER_PATH,
    }
