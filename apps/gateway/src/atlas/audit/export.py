"""Explicit checkpoint anchoring to an operator-managed retention receiver.

The receiver must persist immutable checkpoints and return their exact hash and
count. An HTTP acknowledgement alone cannot establish the receiver's retention
policy; that remains an operational acceptance gate.
"""

import hashlib
import json
import os
from urllib.parse import urlsplit

import httpx


def export_checkpoint(ledger, endpoint):
    parsed = urlsplit(endpoint)
    if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password or parsed.fragment:
        raise ValueError("Checkpoint retention endpoint must be an operator-configured HTTPS URL")
    checkpoint = ledger.sealed_checkpoint()
    serialized = json.dumps(checkpoint, sort_keys=True, separators=(",", ":")).encode()
    headers = {"Content-Type": "application/json", "Idempotency-Key": hashlib.sha256(serialized).hexdigest()}
    token = os.getenv("ATLAS_CHECKPOINT_EXPORT_TOKEN")
    if token:
        headers["Authorization"] = f"Bearer {token}"
    try:
        with (httpx.Client(timeout=5, follow_redirects=False, trust_env=False) as client,
              client.stream("POST", endpoint, content=serialized, headers=headers) as response):
            if response.status_code not in {200, 201}:
                raise ValueError("Retention receiver rejected the checkpoint")
            body = bytearray()
            for chunk in response.iter_bytes():
                body.extend(chunk)
                if len(body) > 16384:
                    raise ValueError("Retention acknowledgement exceeds limit")
        ack = json.loads(body)
        if (not isinstance(ack, dict) or ack.get("last_hash") != checkpoint["last_hash"]
                or type(ack.get("count")) is not int or ack["count"] != checkpoint["count"]):
            raise ValueError("Retention acknowledgement does not match the checkpoint")
        return checkpoint
    except (httpx.HTTPError, ValueError) as exc:
        raise RuntimeError("Checkpoint export was not acknowledged; retry is safe") from exc
