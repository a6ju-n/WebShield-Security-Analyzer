"""Small process-local fixed-window limiter for the local Flask app."""
from collections import OrderedDict
from threading import Lock
from time import monotonic

class RateLimiter:
    def __init__(self, capacity=4096):
        self.capacity = capacity
        self.entries = OrderedDict()
        self.lock = Lock()

    def allow(self, key, limit, seconds=60):
        now = monotonic()
        with self.lock:
            started, count = self.entries.pop(key, (now, 0))
            if now - started >= seconds:
                started, count = now, 0
            allowed = count < limit
            self.entries[key] = (started, count + int(allowed))
            while len(self.entries) > self.capacity:
                self.entries.popitem(last=False)
            return allowed
