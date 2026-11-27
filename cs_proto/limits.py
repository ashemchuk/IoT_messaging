"""Sliding admission windows and temporary IP restrictions."""

from collections import deque
import time

from cs_proto.wire import Error, FrameError


class Admission:
    def __init__(self, audit, clock=time.monotonic):
        self.audit = audit
        self.clock = clock
        self.denied = {}
        self.registering = {}
        self.failing = {}

    def prune(self, now):
        for windows in (self.registering, self.failing):
            for ip, events in list(windows.items()):
                while events and now - events[0] >= 60:
                    events.popleft()
                if not events:
                    del windows[ip]
        for ip, until in list(self.denied.items()):
            if now >= until:
                del self.denied[ip]

    def blocked(self, ip):
        return self.clock() < self.denied.get(ip, float('-inf'))

    def check(self, ip):
        if self.blocked(ip):
            raise FrameError(Error.RATE_LIMIT_EXCEEDED)

    def record(self, ip, *, registration=False):
        self.check(ip)
        now = self.clock()
        self.prune(now)
        windows, maximum = (self.registering, 5) if registration else (self.failing, 10)
        events = windows.setdefault(ip, deque())
        events.append(now)
        if len(events) > maximum:
            self.denied[ip] = now + 60
            self.audit('ip_restricted', ip)
            raise FrameError(Error.RATE_LIMIT_EXCEEDED)
