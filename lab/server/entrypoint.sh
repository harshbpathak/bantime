#!/bin/bash
# Lab server start-up. Installs Bantime with `bantime init` (the same command a real host
# runs), then starts the daemons with the same commands the systemd units use.
set -euo pipefail

: "${BT_FLAGSMITH_URL:?}" "${BT_ENV_KEY:?}" "${BT_FLAG:?}" "${BT_SALT:?}"

ssh-keygen -A >/dev/null
# One real account with a long random password, so no simulated attacker can ever log in.
id labuser >/dev/null 2>&1 || useradd -m -s /bin/bash labuser
echo "labuser:$(head -c 32 /dev/urandom | base64 | tr -d '/+=')" | chpasswd

rm -f /run/rsyslogd.pid
touch /var/log/auth.log
rsyslogd

args=(
  --flagsmith-url "$BT_FLAGSMITH_URL"
  --env-key "$BT_ENV_KEY"
  --flag "$BT_FLAG"
  --unit "${BT_UNIT:-ip}"
  --host-group "${BT_HOST_GROUP:-production}"
  --time-scale "${BT_TIME_SCALE:-1}"
  --salt "$BT_SALT"
  --auth-log /var/log/auth.log
  --stats-bind "0.0.0.0:9922"
  --tarpit-delay "${BT_TARPIT_DELAY:-10}"
  --request-timeout "${BT_REQUEST_TIMEOUT:-10}"
  --no-systemd
)
for net in ${BT_TRUSTED:-}; do args+=(--trusted "$net"); done
if [ -n "${BT_NAMESPACE:-}" ]; then args+=(--namespace "$BT_NAMESPACE"); fi
bantime init "${args[@]}"

# Track /etc/fail2ban in git so `bantime ship` can commit its jail.local change.
if [ ! -d /etc/fail2ban/.git ]; then
  git -C /etc/fail2ban init -q
  git -C /etc/fail2ban add -A
  git -C /etc/fail2ban -c user.name=bantime -c user.email=bantime@localhost commit -qm "baseline after bantime init"
fi

bantime tarpit >>/var/log/bantime-tarpit.log 2>&1 &
bantime watch >>/var/log/bantime-watch.log 2>&1 &
rm -f /var/run/fail2ban/fail2ban.sock
fail2ban-server -xf start >>/var/log/fail2ban-server.log 2>&1 &
/usr/sbin/sshd -D &

echo "lab server ready: $(hostname) flag=$BT_FLAG unit=${BT_UNIT:-ip} namespace=${BT_NAMESPACE:-none}"
wait -n
echo "a daemon exited; stopping container" >&2
exit 1
