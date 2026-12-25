import copy
import hashlib
import json
import os
import threading
import time


class StateUnavailable(RuntimeError):
    pass


class MemoryStore:
    """Process-local reference backend; share an instance for integration tests."""

    shared = False

    def __init__(self):
        self._values = {}
        self._lock = threading.RLock()

    def get(self, namespace, key):
        with self._lock:
            entry = self._values.get((namespace, key))
            if entry is None:
                return None
            value, expires = entry
            if expires <= time.time():
                self._values.pop((namespace, key), None)
                return None
            return copy.deepcopy(value)

    def update(self, namespace, key, transform, ttl=86400):
        with self._lock:
            updated = transform(self.get(namespace, key))
            self._values[(namespace, key)] = (copy.deepcopy(updated), time.time() + ttl)
            return copy.deepcopy(updated)

    def values(self, namespace):
        with self._lock:
            return [value for ns, key in list(self._values) if ns == namespace
                    and (value := self.get(ns, key)) is not None]


class RedisStore:
    """Atomic single-key optimistic transactions; Redis Cluster compatible keys.

    TTL is an idle security-session lifetime, not an approval validity period.
    Approvals additionally enforce their immutable expires_at on every transition.
    """

    shared = True

    def __init__(self, url, prefix="atlas", client=None):
        try:
            import redis
        except ImportError as exc:
            raise StateUnavailable("Install Atlas's redis extra to use shared state") from exc
        self._redis = redis
        self.client = client or redis.Redis.from_url(url, decode_responses=True,
            socket_connect_timeout=2, socket_timeout=2, retry_on_timeout=False)
        self.prefix = prefix

    def _key(self, namespace, key):
        digest = hashlib.sha256(key.encode()).hexdigest()
        return f"{self.prefix}:{namespace}:{digest}"

    def get(self, namespace, key):
        try:
            value = self.client.get(self._key(namespace, key))
            return json.loads(value) if value is not None else None
        except (self._redis.RedisError, ValueError) as exc:
            raise StateUnavailable("Shared state read failed") from exc

    def update(self, namespace, key, transform, ttl=86400):
        redis_key = self._key(namespace, key)
        try:
            for _ in range(16):
                with self.client.pipeline() as pipeline:
                    try:
                        pipeline.watch(redis_key)
                        raw = pipeline.get(redis_key)
                        updated = transform(json.loads(raw) if raw is not None else None)
                        encoded = json.dumps(updated, separators=(",", ":"), allow_nan=False)
                        if len(encoded) > 1024 * 1024:
                            raise StateUnavailable("Shared state record exceeds limit")
                        pipeline.multi()
                        pipeline.set(redis_key, encoded, ex=ttl)
                        pipeline.execute()
                        return updated
                    except self._redis.WatchError:
                        continue
            raise StateUnavailable("Shared state contention limit reached")
        except (self._redis.RedisError, ValueError) as exc:
            raise StateUnavailable("Shared state update failed") from exc

    def values(self, namespace):
        try:
            result = []
            for key in self.client.scan_iter(match=f"{self.prefix}:{namespace}:*", count=100):
                if len(result) >= 10000:
                    raise StateUnavailable("Shared state listing exceeds limit")
                raw = self.client.get(key)
                if raw is not None:
                    result.append(json.loads(raw))
            return result
        except (self._redis.RedisError, ValueError) as exc:
            raise StateUnavailable("Shared state listing failed") from exc


def get_store():
    selected = os.getenv("ATLAS_STATE_BACKEND", "memory")
    if selected == "memory":
        return MemoryStore()
    if selected == "redis":
        url = os.getenv("ATLAS_REDIS_URL")
        if not url:
            raise StateUnavailable("ATLAS_REDIS_URL is required for shared state")
        return RedisStore(url, prefix=os.getenv("ATLAS_STATE_PREFIX", "atlas"))
    raise StateUnavailable("Unknown ATLAS_STATE_BACKEND")
