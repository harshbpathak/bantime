"""The host's connection to Flagsmith (data plane: environment key, SDK).

Two calls per offender, both through the official Python SDK client:

1. `get_identity_flags(identity)` reads the kill switch for this identity without recording
   an exposure. (The raw identities endpoint is used alongside it to read the identity's
   existing traits, so every host agrees on when the identity was first exposed.)
2. `get_experiment_flag(flag, identity, traits)` resolves the policy and records the
   exposure event. This call is the moment the attacker enters the experiment.

Custom events (knock, guess, returned) go through the SDK's event processor.
"""

from __future__ import annotations

import logging
import time
from dataclasses import dataclass, field
from typing import Any, Protocol

import requests

log = logging.getLogger("bantime.gateway")


@dataclass
class FlagResult:
    exists: bool
    enabled: bool
    value: Any = None
    variant: str | None = None
    in_experiment: bool = False
    experiment_id: int | None = None
    experiment_name: str | None = None


@dataclass
class IdentitySnapshot:
    traits: dict[str, Any] = field(default_factory=dict)
    flags: dict[str, FlagResult] = field(default_factory=dict)

    def enabled(self, name: str) -> bool:
        f = self.flags.get(name)
        return bool(f and f.exists and f.enabled)


class Gateway(Protocol):
    def identify(self, identity: str) -> IdentitySnapshot: ...
    def experiment_flag(self, flag: str, identity: str, traits: dict[str, Any]) -> FlagResult: ...
    def environment_flag_enabled(self, flag: str) -> bool: ...
    def track(self, event: str, identity: str) -> None: ...
    def flush(self) -> None: ...
    def close(self) -> None: ...


def _from_sdk_flag(flag) -> FlagResult:
    from flagsmith.models import Flag

    if not isinstance(flag, Flag):
        return FlagResult(exists=False, enabled=False)
    exp = flag.experiment
    return FlagResult(
        exists=True,
        enabled=bool(flag.enabled),
        value=flag.value,
        variant=flag.variant,
        in_experiment=bool(exp and exp.in_experiment and flag.variant is not None),
        experiment_id=exp.id if exp else None,
        experiment_name=exp.name if exp else None,
    )


class SdkGateway:
    """Real gateway backed by the Flagsmith Python SDK."""

    def __init__(self, api_url: str, environment_key: str, events_url: str, timeout: float = 3.0,
                 flush_interval: float = 2.0, enable_events: bool = True, max_buffer: int = 50_000,
                 local: bool = True, refresh_seconds: float = 10.0):
        from flagsmith import Flagsmith
        from flagsmith.analytics import EventProcessorConfig
        from urllib3.util import Retry

        if not environment_key:
            raise ValueError("no Flagsmith environment key configured")
        self.api_url = api_url if api_url.endswith("/") else api_url + "/"
        self.environment_key = environment_key
        self.timeout = timeout
        kwargs: dict[str, Any] = dict(
            environment_key=environment_key,
            api_url=self.api_url,
            request_timeout_seconds=max(1, int(round(timeout))),
            retries=Retry(total=1, backoff_factor=0.1),
        )
        # Local evaluation needs a server-side key ("ser."). The SDK fetches the environment
        # document (flags, segments, experiment splits) once, then refreshes it in the background;
        # each evaluation is then in-process, and exposures still go out as events.
        self.local = bool(local and environment_key.startswith("ser."))
        if self.local:
            kwargs["enable_local_evaluation"] = True
            kwargs["environment_refresh_interval_seconds"] = refresh_seconds
        if enable_events:
            kwargs["enable_events"] = True
            kwargs["event_processor_config"] = EventProcessorConfig(
                events_api_url=events_url, flush_interval_seconds=flush_interval,
                max_buffer_items=max_buffer,
            )
        self.client = Flagsmith(**kwargs)
        if self.local:
            # The SDK fetches the first document inside its constructor, and the in-process hook
            # builds a gateway before it applies any ban, so that fetch keeps the short timeout
            # (fail2ban kills the action after 60 s). Later background refreshes are off the ban
            # path, so allow a slow Flagsmith time to answer.
            self.client.request_timeout_seconds = max(30, int(round(timeout)))
        # When the environment document was last fetched successfully (local mode only).
        self.document_refreshed_at: float | None = None
        if self.local:
            self._track_document_refresh()
        self._session = requests.Session()
        # Custom events go through an at-most-once sender (see events.py); exposures stay on the SDK.
        self.sender = None
        if enable_events:
            from bantime.events import EventSender

            self.sender = EventSender(events_url, environment_key, flush_interval=flush_interval, max_buffer=max_buffer)

    def identify(self, identity: str) -> IdentitySnapshot:
        if self.local:
            if self.client._local_evaluation is None:  # environment document never loaded
                raise ConnectionError("Flagsmith environment document unavailable")
            # environment-level flags (the kill switch); no traits are stored in local mode
            env = self.client.get_environment_flags()
            flags = {name: FlagResult(True, bool(f.enabled), f.value) for name, f in env.flags.items()}
            return IdentitySnapshot(traits={}, flags=flags)
        # GET /identities/?identifier=... returns flags and traits without an exposure event.
        r = self._session.get(
            self.api_url + "identities/",
            params={"identifier": identity},
            headers={"X-Environment-Key": self.environment_key},
            timeout=self.timeout,
        )
        r.raise_for_status()
        data = r.json()
        traits = {t["trait_key"]: t.get("trait_value") for t in data.get("traits", []) or []}
        flags: dict[str, FlagResult] = {}
        for f in data.get("flags", []) or []:
            name = (f.get("feature") or {}).get("name")
            if name:
                flags[name] = FlagResult(exists=True, enabled=bool(f.get("enabled")), value=f.get("feature_state_value"))
        return IdentitySnapshot(traits=traits, flags=flags)

    def _track_document_refresh(self) -> None:
        """Keep `document_refreshed_at` current. The SDK records no fetch time (its
        `_environment_updated_at` is when the document last changed on the server), but each
        successful fetch replaces `client._local_evaluation`, and its polling thread calls
        `client.update_environment()` by attribute, so wrapping that method is enough."""
        if self.client._local_evaluation is not None:
            self.document_refreshed_at = time.time()
        orig = getattr(self.client, "update_environment", None)
        if orig is None:
            return

        def update_environment() -> None:
            before = self.client._local_evaluation
            orig()
            if self.client._local_evaluation is not None and self.client._local_evaluation is not before:
                self.document_refreshed_at = time.time()

        self.client.update_environment = update_environment

    @property
    def document_loaded(self) -> bool | None:
        """Local mode: whether the environment document has been fetched. None in remote mode."""
        return (self.client._local_evaluation is not None) if self.local else None

    def experiment_flag(self, flag: str, identity: str, traits: dict[str, Any]) -> FlagResult:
        return _from_sdk_flag(self.client.get_experiment_flag(flag, identity, traits))

    def environment_flag_enabled(self, flag: str) -> bool:
        return bool(self.client.get_environment_flags().is_feature_enabled(flag))

    def track(self, event: str, identity: str) -> None:
        if self.sender is None:
            raise ValueError("events are not enabled")
        self.sender.track(event, identity)

    def flush(self) -> None:
        if self.sender is not None:
            self.sender.flush()
        self.client.flush_events()

    def close(self) -> None:
        if self.sender is not None:
            try:
                self.sender.close()
            except Exception as exc:  # noqa: BLE001
                log.warning("closing the event sender failed: %s", exc)
        try:
            self.client.close(timeout_seconds=max(3.0, self.timeout * 2))
        except Exception as exc:  # noqa: BLE001
            log.warning("closing the Flagsmith client failed: %s", exc)


def from_config(cfg, enable_events: bool = True) -> SdkGateway:
    return SdkGateway(
        api_url=cfg.flagsmith.api_url,
        environment_key=cfg.flagsmith.environment_key,
        events_url=cfg.flagsmith.resolved_events_url(),
        timeout=cfg.flagsmith.request_timeout,
        enable_events=enable_events,
        max_buffer=cfg.watcher.max_buffered_events,
        local=cfg.flagsmith.local_evaluation,
        refresh_seconds=cfg.flagsmith.environment_refresh,
    )
