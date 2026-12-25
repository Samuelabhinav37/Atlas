"""Shared admission budget, including model requests with no proposed tool calls."""

import json
import os
import time

from fastapi import HTTPException


def reserve_request(store, user):
    limit = int(os.getenv("ATLAS_REQUEST_RATE_LIMIT", "150"))
    seconds = int(os.getenv("ATLAS_REQUEST_RATE_WINDOW_SECONDS", "300"))
    if limit < 1 or seconds < 1:
        raise HTTPException(503, "Invalid request budget configuration")
    key = json.dumps([user.tenant_id, user.user_id])
    def count(previous):
        now = time.time()
        calls = [stamp for stamp in (previous or []) if stamp > now - seconds]
        if len(calls) <= limit:
            calls.append(now)
        return calls
    calls = store.update("request_budget", key, count, ttl=seconds)
    if len(calls) > limit:
        raise HTTPException(429, "Principal request budget exceeded", headers={"Retry-After": str(seconds)})
