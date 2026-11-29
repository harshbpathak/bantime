from __future__ import annotations

import pytest

from bantime import config as C
from bantime.gateway import FlagResult, IdentitySnapshot
from bantime.identity import Hasher

SALT = b"0123456789abcdef0123456789abcdef-test-salt"


class FakeNft:
    def __init__(self, fail_modes=()):
        self.calls: list[tuple] = []
        self.fail_modes = set(fail_modes)

    def apply(self, ip, mode, seconds):
        if mode in self.fail_modes:
            raise RuntimeError(f"nft refused {mode}")
        self.calls.append((ip, mode, seconds))

    def release(self, ip):
        self.calls.append((ip, "release", 0))


class FakeGateway:
    """Stands in for Flagsmith. Records every call."""

    def __init__(self, *, value='{"mode":"ban","seconds":86400}', variant="ban_24h", in_experiment=True,
                 kill=False, traits=None, identify_error=None, flag_error=None, exists=True, enabled=True):
        self.value, self.variant, self.in_experiment = value, variant, in_experiment
        self.kill, self.traits = kill, dict(traits or {})
        self.identify_error, self.flag_error = identify_error, flag_error
        self.exists, self.enabled = exists, enabled
        self.tracked: list[tuple[str, str]] = []
        self.exposures: list[tuple[str, str, dict]] = []
        self.closed = False

    def identify(self, identity):
        if self.identify_error:
            raise self.identify_error
        flags = {"bantime_kill_switch": FlagResult(True, self.kill)}
        return IdentitySnapshot(traits=dict(self.traits), flags=flags)

    def experiment_flag(self, flag, identity, traits):
        if self.flag_error:
            raise self.flag_error
        self.exposures.append((flag, identity, traits))
        return FlagResult(self.exists, self.enabled, self.value, self.variant if self.in_experiment else None,
                          self.in_experiment, 1 if self.in_experiment else None, "exp" if self.in_experiment else None)

    def environment_flag_enabled(self, flag):
        return self.kill

    def track(self, event, identity):
        self.tracked.append((event, identity))

    def flush(self):
        pass

    def close(self):
        self.closed = True


@pytest.fixture
def cfg() -> C.Config:
    c = C.Config()
    c.trusted_networks = ["127.0.0.0/8", "10.0.0.0/8", "2001:db8:ffff::/48"]
    return c


@pytest.fixture
def hasher() -> Hasher:
    return Hasher(SALT, "ip")
