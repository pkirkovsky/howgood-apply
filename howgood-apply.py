"""Submit a signed application for HowGood's Senior Python Engineer position."""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
from pathlib import Path
import shlex
import sys
import urllib.error
import urllib.request

ENDPOINT = "https://howgood-apply-api.howgood.workers.dev/apply"


def sign_body(body: bytes, secret: str) -> str:
    """Compute the hex-encoded HMAC-SHA256 signature of the raw request body."""
    return hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()


def build_headers(signature: str) -> dict[str, str]:
    """Build HTTP headers for the signed application request."""
    return {
        "Content-Type": "application/json",
        "Accept": "application/json",
        "User-Agent": (
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
            "AppleWebKit/537.36 (KHTML, like Gecko) "
            "Chrome/131.0.0.0 Safari/537.36"
        ),
        "X-HMAC-Signature": signature,
    }


def build_curl_command(endpoint: str, raw_body: bytes, signature: str) -> str:
    """Build a shell-escaped curl command for submitting the signed request."""
    parts = ["curl", "-i", "-X", "POST", shlex.quote(endpoint)]
    for name, value in build_headers(signature).items():
        parts.extend(["-H", shlex.quote(f"{name}: {value}")])
    parts.extend(["--data-raw", shlex.quote(raw_body.decode("utf-8"))])
    return " ".join(parts)


def submit_application(
    endpoint: str,
    raw_body: bytes,
    signature: str,
) -> int:
    """POST the signed application payload and return process exit code."""
    request = urllib.request.Request(
        endpoint,
        data=raw_body,
        method="POST",
        headers=build_headers(signature),
    )

    try:
        with urllib.request.urlopen(request, timeout=15) as response:
            response_body = response.read().decode("utf-8")
            print(response.status, response_body)
            return 0 if response.status == 201 else 1
    except urllib.error.HTTPError as exc:
        error_body = exc.read().decode("utf-8", errors="replace")
        print(f"{exc.code} {error_body}", file=sys.stderr)
        return 1
    except urllib.error.URLError as exc:
        print(f"Request failed: {exc.reason}", file=sys.stderr)
        return 1


def load_payload(source: str | None) -> dict[str, object]:
    """Load and validate a JSON object payload from a file path or stdin."""
    try:
        if source == "-" or (source is None and not sys.stdin.isatty()):
            raw_text = sys.stdin.read()
        elif source is not None:
            raw_text = Path(source).read_text(encoding="utf-8")
        else:
            raise RuntimeError("Provide a payload JSON file path or pipe JSON via stdin.")
    except OSError as exc:
        raise RuntimeError(f"Failed to read payload from {source}: {exc}") from exc

    try:
        payload = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"Invalid JSON payload: {exc}") from exc

    if not isinstance(payload, dict):
        raise RuntimeError("Payload JSON must be an object.")
    return payload


def load_signed_payload(source: str | None) -> tuple[bytes, str]:
    """Load the HMAC secret and payload, returning serialized bytes and signature."""
    secret = os.environ.get("HOWGOOD_APPLY_SECRET")
    if not secret:
        raise RuntimeError("HOWGOOD_APPLY_SECRET environment variable is required.")
    payload = load_payload(source)
    raw_body = json.dumps(payload).encode("utf-8")
    return raw_body, sign_body(raw_body, secret)


def main() -> int:
    """Parse CLI arguments and print or submit the signed application."""
    parser = argparse.ArgumentParser(
        description="Submit application for HowGood's Senior Python Engineer position. (be sure to set HOWGOOD_APPLY_SECRET)"
    )
    parser.add_argument(
        "payload",
        nargs="?",
        metavar="PAYLOAD_FILE",
        help="Path to the JSON payload file (omit or use '-' to read from stdin).",
    )
    mode_group = parser.add_mutually_exclusive_group()
    mode_group.add_argument(
        "--dry-run",
        action="store_true",
        help="Print the signed payload without sending the HTTP request.",
    )
    mode_group.add_argument(
        "--curl",
        action="store_true",
        help="Print a curl command to send the signed request instead of sending it directly.",
    )
    mode_group.add_argument(
        "--prod",
        action="store_true",
        help="Send the signed POST request to the production endpoint.",
    )
    args = parser.parse_args()

    try:
        match args:
            case argparse.Namespace(dry_run=True, payload=source):
                raw_body, signature = load_signed_payload(source)
                print(f"Endpoint: {ENDPOINT}")
                print(f"X-HMAC-Signature: {signature}")
                print(raw_body.decode("utf-8"))
                return 0
            case argparse.Namespace(curl=True, payload=source):
                raw_body, signature = load_signed_payload(source)
                print(build_curl_command(ENDPOINT, raw_body, signature))
                return 0
            case argparse.Namespace(prod=True, payload=source):
                raw_body, signature = load_signed_payload(source)
                return submit_application(ENDPOINT, raw_body, signature)
            case _:
                parser.print_help()
                return 2
    except RuntimeError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
