#!/usr/bin/env python3
"""
B12 application submission script.

- Builds a canonical JSON payload (sorted keys + compact separators)
- Signs the raw JSON bytes using HMAC-SHA256
- Sends POST request to B12
- Prints receipt token returned by server
"""

import os
import sys
import json
import hmac
import hashlib
import datetime
import urllib.request

B12_URL = "https://b12.io/apply/submission"
DEFAULT_SECRET = "hello-there-from-b12"


def iso_timestamp() -> str:
    # ISO 8601 with milliseconds and Z suffix
    return (
        datetime.datetime.now(datetime.timezone.utc)
        .isoformat(timespec="milliseconds")
        .replace("+00:00", "Z")
    )


def canonical_json(payload: dict) -> bytes:
    # Must be compact and sorted, UTF-8 encoded
    s = json.dumps(payload, separators=(",", ":"), sort_keys=True, ensure_ascii=False)
    return s.encode("utf-8")


def sign(body: bytes, secret: str) -> str:
    digest = hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


def derive_action_run_link() -> str | None:
    """
    Derive the GitHub Actions run link automatically when running in CI.
    Example:
    https://github.com/<owner>/<repo>/actions/runs/<run_id>
    """
    server = os.getenv("GITHUB_SERVER_URL", "https://github.com")
    repo = os.getenv("GITHUB_REPOSITORY")
    run_id = os.getenv("GITHUB_RUN_ID")

    if repo and run_id:
        return f"{server}/{repo}/actions/runs/{run_id}"
    return None


def main() -> int:
    # Required environment vars
    name = os.getenv("NAME")
    email = os.getenv("EMAIL")
    resume_link = os.getenv("RESUME_LINK")
    repository_link = os.getenv("REPOSITORY_LINK")

    if not all([name, email, resume_link, repository_link]):
        print(
            "Missing required env vars. Set NAME, EMAIL, RESUME_LINK, REPOSITORY_LINK.",
            file=sys.stderr,
        )
        return 2

    # action_run_link must be a URL to the CI run page
    action_run_link = os.getenv("ACTION_RUN_LINK") or derive_action_run_link()
    if not action_run_link:
        print(
            "Missing ACTION_RUN_LINK and unable to derive it. Provide ACTION_RUN_LINK env var.",
            file=sys.stderr,
        )
        return 2

    secret = os.getenv("B12_SECRET", DEFAULT_SECRET)

    payload = {
        "timestamp": iso_timestamp(),
        "name": name,
        "email": email,
        "resume_link": resume_link,
        "repository_link": repository_link,
        "action_run_link": action_run_link,
    }

    body = canonical_json(payload)
    signature = sign(body, secret)

    req = urllib.request.Request(
        B12_URL,
        data=body,
        headers={
            "Content-Type": "application/json; charset=utf-8",
            "X-Signature-256": signature,
        },
        method="POST",
    )

    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            resp_text = resp.read().decode("utf-8")

        data = json.loads(resp_text)
        receipt = data.get("receipt")

        if receipt:
            print(receipt)
            return 0

        print(resp_text)
        return 1

    except Exception as e:
        print(f"Request failed: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
