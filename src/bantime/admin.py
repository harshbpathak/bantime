"""Flagsmith Admin API client (control plane: organisation API key).

Used by `bantime setup`, `aa`, `killswitch`, `report` and the results board. Hosts never
hold this key; they only hold an environment key (see gateway.py).

Every endpoint here was checked against a running self-hosted Flagsmith with
Experimentation enabled.
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Any

import requests


class AdminError(RuntimeError):
    def __init__(self, method: str, path: str, status: int, body: Any):
        self.status = status
        self.body = body
        super().__init__(f"{method} {path} -> HTTP {status}: {str(body)[:400]}")


def _items(body: Any) -> list[dict]:
    return body["results"] if isinstance(body, dict) and "results" in body else body


@dataclass
class Admin:
    base_url: str  # e.g. http://localhost:8000 (no /api/v1)
    api_key: str
    timeout: float = 60.0

    def __post_init__(self) -> None:
        self.base_url = self.base_url.rstrip("/")
        if self.base_url.endswith("/api/v1"):
            self.base_url = self.base_url[: -len("/api/v1")]
        self.s = requests.Session()
        self.s.headers.update({"Authorization": f"Api-Key {self.api_key}", "Content-Type": "application/json"})

    def call(self, method: str, path: str, body: Any = None, *, params: dict | None = None,
             ok: tuple[int, ...] = (200, 201, 202, 204)) -> requests.Response:
        # a pagination `next` link is already absolute
        url = path if path.startswith(("http://", "https://")) else f"{self.base_url}/api/v1{path}"
        attempts = 3 if method == "GET" else 1  # only reads are retried: a write may have landed
        for attempt in range(attempts):
            try:
                r = self.s.request(method, url, json=body, params=params, timeout=self.timeout)
                break
            except (requests.ConnectionError, requests.Timeout):
                if attempt == attempts - 1:
                    raise
                time.sleep(3 * (attempt + 1))
        if r.status_code not in ok:
            try:
                b = r.json()
            except ValueError:
                b = r.text
            raise AdminError(method, path, r.status_code, b)
        return r

    def get(self, path: str, **kw) -> Any:
        return self.call("GET", path, **kw).json()

    def get_all(self, path: str, params: dict | None = None, max_pages: int = 100) -> list[dict]:
        """A list endpoint's items, following DRF `next` links so a long list is never cut at one page."""
        body = self.get(path, params=params)
        items = list(_items(body) or [])
        for _ in range(max_pages):
            nxt = body.get("next") if isinstance(body, dict) else None
            if not nxt:
                break
            body = self.get(nxt)
            items += _items(body) or []
        return items

    def post(self, path: str, body: Any = None, **kw) -> Any:
        r = self.call("POST", path, body, **kw)
        return r.json() if r.content else None

    def patch(self, path: str, body: Any, **kw) -> Any:
        return self.call("PATCH", path, body, **kw).json()

    # ---------------------------------------------------------------- structure
    def organisations(self) -> list[dict]:
        return self.get_all("/organisations/")

    def ensure_project(self, org_id: int, name: str) -> dict:
        for p in self.get_all("/projects/", params={"organisation": org_id}):
            if p["name"] == name:
                return p
        return self.post("/projects/", {"name": name, "organisation": org_id})

    def find_project(self, name: str) -> dict | None:
        for p in self.get_all("/projects/"):
            if p["name"] == name:
                return p
        return None

    def environments(self, project_id: int) -> list[dict]:
        return self.get_all("/environments/", params={"project": project_id})

    def ensure_environment(self, project_id: int, name: str) -> dict:
        for e in self.environments(project_id):
            if e["name"] == name:
                return e
        return self.post("/environments/", {"name": name, "project": project_id})

    def ensure_server_key(self, env_key: str, name: str) -> str:
        for k in self.get_all(f"/environments/{env_key}/api-keys/"):
            if k["name"] == name and k.get("active", True):
                return k["key"]
        return self.post(f"/environments/{env_key}/api-keys/", {"name": name})["key"]

    def ensure_warehouse(self, env_key: str) -> dict:
        conns = self.get_all(f"/environments/{env_key}/warehouse-connections/")
        if conns:
            return conns[0]
        return self.post(f"/environments/{env_key}/warehouse-connections/",
                         {"warehouse_type": "postgres", "config": {"source": "flagsmith_database"}})

    # ---------------------------------------------------------------- flags
    def find_feature(self, project_id: int, name: str) -> dict | None:
        for f in self.get_all(f"/projects/{project_id}/features/", params={"search": name}):
            if f["name"] == name:
                return f
        return None

    def ensure_mv_flag(self, project_id: int, name: str, control_value: str, options: dict[str, str],
                       description: str = "") -> tuple[dict, dict[str, int]]:
        feat = self.find_feature(project_id, name)
        if feat is None:
            feat = self.post(f"/projects/{project_id}/features/", {
                "name": name, "type": "MULTIVARIATE", "initial_value": control_value,
                "default_enabled": True, "description": description})
        fid = feat["id"]
        base = f"/projects/{project_id}/features/{fid}/mv-options/"
        existing = {o.get("key"): o for o in self.get_all(base)}
        for key, value in options.items():
            if key not in existing:
                self.post(base, {"feature": fid, "type": "unicode", "string_value": value,
                                 "default_percentage_allocation": 0, "key": key})
        opts = {o["key"]: o["id"] for o in self.get_all(base) if o.get("key")}
        return feat, opts

    def mv_option_keys(self, project_id: int, feature_id: int) -> dict[int, str]:
        """Multivariate option id -> its key (e.g. 1 -> "ban_24h"), for reading rollout_variant."""
        base = f"/projects/{project_id}/features/{feature_id}/mv-options/"
        return {o["id"]: o["key"] for o in self.get_all(base) if o.get("key")}

    def ensure_bool_flag(self, project_id: int, name: str, description: str = "") -> dict:
        feat = self.find_feature(project_id, name)
        if feat is None:
            feat = self.post(f"/projects/{project_id}/features/", {
                "name": name, "type": "STANDARD", "default_enabled": False, "description": description})
        return feat

    def env_feature_state(self, env_key: str, feature_id: int) -> dict:
        states = self.get_all(f"/environments/{env_key}/featurestates/", params={"feature": feature_id})
        for st in states:
            if st.get("feature_segment") is None and st.get("identity") is None:
                return st
        raise AdminError("GET", f"/environments/{env_key}/featurestates/", 404, "no environment feature state")

    def set_enabled(self, env_key: str, feature_id: int, enabled: bool) -> dict:
        st = self.env_feature_state(env_key, feature_id)
        return self.patch(f"/environments/{env_key}/featurestates/{st['id']}/", {"enabled": enabled})

    # ---------------------------------------------------------------- segments
    def segments(self, project_id: int) -> list[dict]:
        return self.get_all(f"/projects/{project_id}/segments/", params={"page_size": 999})

    def ensure_segment(self, project_id: int, name: str, rules: list[dict], description: str = "",
                       update: bool = True) -> dict:
        body = {"name": name, "project": project_id, "description": description, "rules": rules}
        for s in self.segments(project_id):
            if s["name"] == name:
                if update:
                    return self.call("PUT", f"/projects/{project_id}/segments/{s['id']}/", body).json()
                return s
        return self.post(f"/projects/{project_id}/segments/", body)

    def segment_overrides(self, env_key: str, feature_id: int) -> list[dict]:
        return [st for st in self.get_all(f"/environments/{env_key}/featurestates/", params={"feature": feature_id})
                if st.get("feature_segment") is not None]

    def ensure_segment_override(self, env_key: str, feature_id: int, segment_id: int, value: str,
                                enabled: bool = True, priority: int | None = None) -> dict:
        seg_body: dict[str, Any] = {"segment": segment_id}
        if priority is not None:
            seg_body["priority"] = priority
        try:
            return self.post(f"/environments/{env_key}/features/{feature_id}/create-segment-override/", {
                "feature_segment": seg_body, "enabled": enabled,
                "feature_state_value": {"type": "unicode", "string_value": value}})
        except AdminError as exc:
            if "already overridden" not in str(exc.body):
                raise
            return {"existing": True}

    # ---------------------------------------------------------------- metrics
    def ensure_metric(self, env_key: str, name: str, aggregation: str, direction: str, event: str,
                      description: str) -> dict:
        for m in self.get_all(f"/environments/{env_key}/experiment-metrics/", params={"q": name}):
            if m["name"] == name:
                return m
        return self.post(f"/environments/{env_key}/experiment-metrics/", {
            "name": name, "description": description, "aggregation": aggregation, "direction": direction,
            "definition": {"version": 1, "event": event}})

    # ---------------------------------------------------------------- experiments
    def experiments(self, env_key: str, q: str | None = None) -> list[dict]:
        params = {"q": q} if q else None
        return self.get_all(f"/environments/{env_key}/experiments/", params=params)

    def experiment(self, env_key: str, eid: int) -> dict:
        return self.get(f"/environments/{env_key}/experiments/{eid}/")

    def active_experiment(self, env_key: str, feature_id: int) -> dict | None:
        for e in self.experiments(env_key):
            if e["feature"]["id"] == feature_id and e["status"] != "completed":
                return e
        return None

    def latest_experiment(self, env_key: str, feature_id: int) -> dict | None:
        mine = [e for e in self.experiments(env_key) if e["feature"]["id"] == feature_id]
        if not mine:
            return None
        active = [e for e in mine if e["status"] != "completed"]
        pool = active or mine
        return max(pool, key=lambda e: e["id"])

    def create_experiment(self, env_key: str, body: dict) -> dict:
        return self.post(f"/environments/{env_key}/experiments/", body)

    def transition(self, env_key: str, eid: int, action: str, body: dict | None = None) -> dict:
        return self.post(f"/environments/{env_key}/experiments/{eid}/{action}/", body)

    def refresh(self, env_key: str, eid: int, what: str) -> tuple[bool, str]:
        """Ask Flagsmith to recompute `exposures` or `results`. Returns (accepted, message)."""
        r = self.call("POST", f"/environments/{env_key}/experiments/{eid}/{what}/refresh/", ok=(202, 400, 429))
        if r.status_code == 202:
            return True, "refresh requested"
        try:
            detail = r.json()
        except ValueError:
            detail = r.text
        return False, f"HTTP {r.status_code}: {detail}"

    def computed(self, env_key: str, eid: int, what: str) -> dict | None:
        return self.get(f"/environments/{env_key}/experiments/{eid}/{what}/").get(what)

    def wait_computed(self, env_key: str, eid: int, what: str, newer_than: str | None,
                      timeout: float = 120) -> dict | None:
        deadline = time.time() + timeout
        while True:
            comp = self.computed(env_key, eid, what)
            if comp and comp.get("as_of") and (newer_than is None or comp["as_of"] > newer_than):
                return comp
            if time.time() > deadline:
                return comp
            time.sleep(2)
