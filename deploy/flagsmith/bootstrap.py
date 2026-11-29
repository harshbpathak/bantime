"""Bring up the self-hosted Flagsmith in this folder and mint an organisation API key.

For the lab and for a first install. It:

1. writes deploy/flagsmith/.env with random secrets if it does not exist (mode 0600),
2. runs `docker compose up -d postgres migrate-db flagsmith flagsmith-task-processor`,
3. waits for http://localhost:8000/health,
4. creates the first user (sign-up is open until you close it), an organisation, and an
   organisation (admin) API key,
5. writes the key to deploy/flagsmith/admin-key (mode 0600, git-ignored) and prints only
   where it is, never the key itself.

    python deploy/flagsmith/bootstrap.py
    export BANTIME_ADMIN_KEY="$(cat deploy/flagsmith/admin-key)"   # PowerShell: $env:BANTIME_ADMIN_KEY = Get-Content deploy/flagsmith/admin-key

Re-running reuses the existing user and organisation and mints a fresh key.
"""

from __future__ import annotations

import argparse
import json
import os
import secrets
import subprocess
import sys
import time
from pathlib import Path

import requests

HERE = Path(__file__).resolve().parent
ENV_FILE = HERE / ".env"
KEY_FILE = HERE / "admin-key"
LOGIN_FILE = HERE / "admin-login.json"


def private_write(path: Path, text: str) -> None:
    path.write_text(text, encoding="utf-8")
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def write_env() -> None:
    if ENV_FILE.exists():
        print(f"keeping {ENV_FILE}")
        return
    example = (HERE / ".env.example").read_text(encoding="utf-8")
    lines = []
    for line in example.splitlines():
        key = line.split("=", 1)[0]
        if key in ("POSTGRES_PASSWORD", "DJANGO_SECRET_KEY", "WAREHOUSE_CREDENTIALS_SECRET"):
            line = f"{key}={secrets.token_hex(32)}"
        elif key == "ALLOW_REGISTRATION_WITHOUT_INVITE":
            line = f"{key}=true"
        elif key == "BANTIME_BOARD_KEY":
            line = f"{key}=unset"
        lines.append(line)
    private_write(ENV_FILE, "\n".join(lines) + "\n")
    print(f"wrote {ENV_FILE} with fresh random secrets")


def compose_up() -> None:
    cmd = ["docker", "compose", "up", "-d", "postgres", "migrate-db", "flagsmith", "flagsmith-task-processor"]
    print("$", " ".join(cmd))
    subprocess.run(cmd, cwd=HERE, check=True)


def wait_healthy(base: str, timeout: float) -> None:
    end = time.time() + timeout
    while time.time() < end:
        try:
            if requests.get(f"{base}/health", timeout=3).ok:
                print(f"Flagsmith is up at {base}")
                return
        except requests.RequestException:
            pass
        time.sleep(3)
    sys.exit(f"Flagsmith did not answer at {base}/health within {timeout:.0f} s "
             f"(docker compose logs flagsmith migrate-db)")


def token(base: str, email: str, password: str) -> str:
    api = f"{base}/api/v1"
    r = requests.post(f"{api}/auth/users/", json={
        "email": email, "password": password, "re_password": password,
        "first_name": "Bantime", "last_name": "Lab"}, timeout=30)
    if r.ok and r.json().get("key"):
        print(f"created user {email}")
        return r.json()["key"]
    r = requests.post(f"{api}/auth/login/", json={"email": email, "password": password}, timeout=30)
    if not r.ok or not r.json().get("key"):
        sys.exit(f"could not sign up or log in as {email}: {r.status_code} {r.text[:300]}")
    print(f"logged in as {email}")
    return r.json()["key"]


def org_key(base: str, tok: str, org_name: str) -> str:
    api = f"{base}/api/v1"
    h = {"Authorization": f"Token {tok}"}
    orgs = requests.get(f"{api}/organisations/", headers=h, timeout=30).json()
    orgs = orgs.get("results", orgs) if isinstance(orgs, dict) else orgs
    org = next((o for o in orgs if o.get("name") == org_name), None)
    if org is None:
        r = requests.post(f"{api}/organisations/", headers=h, json={"name": org_name}, timeout=30)
        r.raise_for_status()
        org = r.json()
        print(f"created organisation {org_name!r}")
    r = requests.post(f"{api}/organisations/{org['id']}/master-api-keys/", headers=h,
                      json={"name": f"bantime {int(time.time())}", "is_admin": True}, timeout=30)
    if not r.ok:
        sys.exit(f"could not create an organisation API key: {r.status_code} {r.text[:300]}")
    return r.json()["key"]


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--url", default="http://localhost:8000")
    ap.add_argument("--org", default="Bantime")
    ap.add_argument("--no-compose", action="store_true", help="Flagsmith is already running")
    ap.add_argument("--timeout", type=float, default=600)
    a = ap.parse_args()
    if not a.no_compose:
        write_env()
        compose_up()
    wait_healthy(a.url, a.timeout)
    if LOGIN_FILE.exists():
        login = json.loads(LOGIN_FILE.read_text(encoding="utf-8"))
    else:
        login = {"email": "lab@bantime.invalid", "password": secrets.token_urlsafe(24)}
        private_write(LOGIN_FILE, json.dumps(login))
    tok = token(a.url, login["email"], login["password"])
    key = org_key(a.url, tok, a.org)
    private_write(KEY_FILE, key + "\n")
    print(f"organisation API key written to {KEY_FILE} (mode 0600, git-ignored); "
          f"dashboard login in {LOGIN_FILE}")


if __name__ == "__main__":
    main()
