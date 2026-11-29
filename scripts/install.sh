#!/bin/sh
# Bantime installer for a Debian or Ubuntu host.
#
#   curl -fsSL https://raw.githubusercontent.com/harshbpathak/bantime/main/scripts/install.sh | sudo sh
#   sh install.sh --help
#
# Installs the packages Bantime needs, a virtualenv in /opt/bantime with Bantime from GitHub,
# the /usr/local/bin/bantime link and an empty /etc/bantime (mode 700). It stops before
# `bantime init` and prints the commands to run next. It never takes keys or salts.
# Safe to run again: it reuses what is already there and upgrades Bantime.

set -eu

REPO_URL="https://github.com/harshbpathak/bantime"
BANTIME_REF="${BANTIME_REF:-main}"
BANTIME_PKG="${BANTIME_PKG:-git+${REPO_URL}@${BANTIME_REF}}"
PREFIX="/opt/bantime"
LINK="/usr/local/bin/bantime"
CONF_DIR="/etc/bantime"
STATE_DIR="/var/lib/bantime"
UNITS="bantime-watch bantime-tarpit bantime-firewall"
APT_PACKAGES="fail2ban nftables python3 python3-venv git"
# Testing hooks: print actions instead of running them, read another os-release file,
# and try another interpreter first (BANTIME_PYTHON).
DRY_RUN="${BANTIME_INSTALL_DRY_RUN:-0}"
OS_RELEASE="${BANTIME_OS_RELEASE:-/etc/os-release}"

say() { printf 'bantime-install: %s\n' "$*"; }
warn() { printf 'bantime-install: warning: %s\n' "$*" >&2; }
die() { printf 'bantime-install: error: %s\n' "$*" >&2; exit 1; }

run() {
    if [ "$DRY_RUN" = "1" ]; then
        printf '+ %s\n' "$*"
    else
        "$@"
    fi
}

usage() {
    cat <<'EOF'
Usage: install.sh [--no-apt] [--uninstall [--purge]] [--help]

Installs Bantime on a Debian 12 or Ubuntu 22.04+ host, as root:

  curl -fsSL https://raw.githubusercontent.com/harshbpathak/bantime/main/scripts/install.sh | sudo sh

  1. checks for root, Debian/Ubuntu and Python 3.11+
  2. apt-installs fail2ban, nftables, python3-venv and git if missing
  3. creates the virtualenv /opt/bantime and pip-installs Bantime into it
  4. links /usr/local/bin/bantime and creates /etc/bantime (mode 700)

It stops before `bantime init` and prints the commands to run next. It takes no keys or
salts: you give those to `bantime init` yourself. Running it again upgrades Bantime.

Options:
  --no-apt      do not run apt-get; fail if a required tool is missing
  --uninstall   remove the Bantime firewall table, stop and disable the bantime-* units,
                remove Bantime's fail2ban files, /opt/bantime and /usr/local/bin/bantime
                (keeps /etc/bantime and /var/lib/bantime)
  --purge       with --uninstall: also delete /etc/bantime and /var/lib/bantime
  -h, --help    show this help

Environment:
  BANTIME_REF   git branch, tag or commit to install (default: main)
  BANTIME_PKG   pip requirement to install instead, e.g. a wheel path
                (default: git+https://github.com/harshbpathak/bantime@$BANTIME_REF)

When piping into sh, pass options after `-s --`:
  curl -fsSL .../install.sh | sudo sh -s -- --no-apt
EOF
}

# ---- arguments (no option takes a value) ----------------------------------------------------

USE_APT=1
UNINSTALL=0
PURGE=0
for arg in "$@"; do
    case "$arg" in
        -h|--help) usage; exit 0 ;;
        --no-apt) USE_APT=0 ;;
        --uninstall) UNINSTALL=1 ;;
        --purge) PURGE=1 ;;
        --env-key*|--salt*|--flagsmith-url*|--trusted*|--api-key*)
            # Never echo what follows: it may be a secret.
            die "this installer takes no keys, salts or URLs; pass ${arg%%=*} to \`bantime init\` after it finishes" ;;
        -*) die "unknown option ${arg%%=*} (see --help)" ;;
        *) die "unexpected argument (not shown; see --help)" ;;
    esac
done
if [ "$PURGE" = "1" ] && [ "$UNINSTALL" = "0" ]; then
    die "--purge only works with --uninstall"
fi

# ---- checks ---------------------------------------------------------------------------------

check_root() {
    uid=$(id -u 2>/dev/null || echo unknown)
    [ "$uid" = "0" ] || die "run this as root, e.g. curl -fsSL <url> | sudo sh"
}

check_os() {
    [ -r "$OS_RELEASE" ] || die "cannot read $OS_RELEASE; Bantime supports Debian 12 and Ubuntu 22.04+"
    os_id=$(sed -n 's/^ID=//p' "$OS_RELEASE" | tr -d '"' | head -n 1)
    os_like=$(sed -n 's/^ID_LIKE=//p' "$OS_RELEASE" | tr -d '"' | head -n 1)
    os_name=$(sed -n 's/^PRETTY_NAME=//p' "$OS_RELEASE" | tr -d '"' | head -n 1)
    case " $os_id $os_like " in
        *" debian "*|*" ubuntu "*) say "system: ${os_name:-$os_id}" ;;
        *) die "this installer supports Debian and Ubuntu only (found ${os_name:-${os_id:-unknown}}); see docs/DEPLOY.md for the manual steps" ;;
    esac
}

# Prints MAJOR.MINOR of the given interpreter, or nothing.
py_version() {
    "$1" -c 'import sys; print("%d.%d" % sys.version_info[:2])' 2>/dev/null || true
}

py_ok() {
    v=$(py_version "$1")
    [ -n "$v" ] || return 1
    major=${v%%.*}
    minor=${v#*.}
    [ "$major" -gt 3 ] 2>/dev/null || { [ "$major" -eq 3 ] && [ "$minor" -ge 11 ]; } 2>/dev/null
}

# Sets PY to the first Python 3.11+ found.
find_python() {
    PY=""
    for cand in ${BANTIME_PYTHON:-} python3 python3.13 python3.12 python3.11; do
        if command -v "$cand" >/dev/null 2>&1 && py_ok "$cand"; then
            PY=$cand
            return 0
        fi
    done
    return 1
}

pkg_installed() {
    dpkg-query -W -f='${Status}' "$1" 2>/dev/null | grep -q 'install ok installed'
}

apt_install() {
    say "installing with apt-get: $*"
    if [ "$APT_UPDATED" = "0" ]; then
        run env DEBIAN_FRONTEND=noninteractive apt-get update -q
        APT_UPDATED=1
    fi
    run env DEBIAN_FRONTEND=noninteractive apt-get install -y -q "$@"
}

install_packages() {
    APT_UPDATED=0
    if [ "$USE_APT" = "1" ]; then
        missing=""
        for p in $APT_PACKAGES; do
            pkg_installed "$p" || missing="$missing $p"
        done
        if [ -n "$missing" ]; then
            # shellcheck disable=SC2086
            apt_install $missing
        else
            say "packages already installed: $APT_PACKAGES"
        fi
    else
        say "--no-apt: checking the required tools instead of installing them"
        for tool in fail2ban-client nft; do
            command -v "$tool" >/dev/null 2>&1 || die "$tool not found; install fail2ban and nftables, or drop --no-apt"
        done
        case "$BANTIME_PKG" in
            git+*) command -v git >/dev/null 2>&1 || die "git not found (needed to install from GitHub); install it or drop --no-apt" ;;
        esac
    fi

    if ! find_python; then
        if [ "$USE_APT" = "1" ] && apt-cache show python3.11 >/dev/null 2>&1; then
            # Ubuntu 22.04 ships Python 3.10 as python3; 3.11 is a separate package.
            apt_install python3.11 python3.11-venv
            find_python || [ "$DRY_RUN" = "1" ] || die "python3.11 installed but not usable"
            [ -n "$PY" ] || PY=python3.11
        else
            die "Bantime needs Python 3.11 or newer (python3 is $(py_version python3 || true)); install python3.11 and python3.11-venv"
        fi
    fi
    say "python: $PY ($(py_version "$PY"))"
}

# ---- install --------------------------------------------------------------------------------

make_venv() {
    if [ -x "$PREFIX/bin/python" ]; then
        if py_ok "$PREFIX/bin/python"; then
            say "reusing the virtualenv in $PREFIX"
            return 0
        fi
        die "$PREFIX holds a virtualenv older than Python 3.11; run with --uninstall first, then again"
    fi
    if [ -e "$PREFIX" ] && [ ! -d "$PREFIX" ]; then
        die "$PREFIX exists and is not a directory"
    fi
    say "creating the virtualenv $PREFIX"
    if ! run "$PY" -m venv "$PREFIX"; then
        die "\`$PY -m venv\` failed; install python3-venv (or python3.11-venv) and run this again"
    fi
}

pip_install() {
    say "installing Bantime from $BANTIME_PKG"
    run "$PREFIX/bin/python" -m pip install --quiet --disable-pip-version-check --upgrade "$BANTIME_PKG" \
        || die "pip install failed; check that this host can reach github.com (or set BANTIME_PKG)"
}

link_bin() {
    if [ -L "$LINK" ]; then
        target=$(readlink "$LINK" || true)
        if [ "$target" = "$PREFIX/bin/bantime" ]; then
            say "$LINK already points to $PREFIX/bin/bantime"
            return 0
        fi
        warn "$LINK pointed to $target; repointing it to $PREFIX/bin/bantime"
    elif [ -e "$LINK" ]; then
        die "$LINK exists and is not a symlink; move it away and run this again"
    fi
    run mkdir -p "$(dirname "$LINK")"
    run ln -sfn "$PREFIX/bin/bantime" "$LINK"
    say "linked $LINK"
}

make_conf_dir() {
    run install -d -m 700 "$CONF_DIR"
    run chmod 700 "$CONF_DIR"
    say "$CONF_DIR is ready (mode 700)"
}

operator_ip() {
    ip=""
    for v in "${SSH_CLIENT:-}" "${SSH_CONNECTION:-}"; do
        if [ -n "$v" ]; then
            ip=${v%% *}
            break
        fi
    done
    printf '%s' "$ip"
}

next_steps() {
    version=$("$LINK" --version 2>/dev/null || echo "bantime")
    ip=$(operator_ip)
    if [ -n "$ip" ]; then
        trusted="$ip/32"
    else
        trusted="<your home or office IP>/32"
    fi
    cat <<EOF

$version is installed. It is not running yet and has changed no firewall rule or fail2ban setting.

BEFORE YOU GO ON: open your provider's web console for this host and check that you can log
in through it. If a rule ever blocks your SSH session, the console still works; from there
run \`sudo bantime firewall remove\` (removes every Bantime rule) or
\`sudo bantime release <your IP>\`.

Next, copy the fleet salt here (scp fleet.salt <host>:) and run:

  chmod 600 fleet.salt
  sudo git -C /etc/fail2ban init      # optional (or etckeeper): lets \`bantime ship\` commit
  sudo bantime init \\
      --flagsmith-url https://flags.example.com \\
      --env-key <server-side key from bantime-keys.json> \\
      --trusted $trusted \\
      --salt-file fleet.salt
  rm fleet.salt
  sudo bantime doctor

Always pass --trusted with every address you manage this host from: sudo usually drops
\$SSH_CLIENT, so \`init\` may not see where you are connected from. \`doctor\` must end with
"all checks passed".
For the A/A host add --flag bantime_ssh_offender_policy_aa --namespace aa; for the /24 host
add --flag bantime_ssh_offender_policy_net24 --unit net24. Full sequence: docs/DEPLOY.md.
EOF
}

do_install() {
    check_root
    check_os
    install_packages
    make_venv
    pip_install
    link_bin
    make_conf_dir
    next_steps
}

# ---- uninstall ------------------------------------------------------------------------------

do_uninstall() {
    check_root
    say "uninstalling Bantime"
    have_systemctl=0
    if command -v systemctl >/dev/null 2>&1; then
        have_systemctl=1
    fi
    if [ "$have_systemctl" = "1" ]; then
        for u in $UNITS; do
            if [ -e "/etc/systemd/system/$u.service" ]; then
                run systemctl disable --now "$u.service" || warn "could not stop $u.service"
            fi
        done
    fi
    # Stopping bantime-firewall already removes the table; do it again in case it never ran.
    if [ -x "$PREFIX/bin/bantime" ] && [ -e "$CONF_DIR/bantime.toml" ]; then
        run "$PREFIX/bin/bantime" firewall remove || warn "\`bantime firewall remove\` failed"
    elif command -v nft >/dev/null 2>&1; then
        if nft list table inet bantime >/dev/null 2>&1; then
            run nft delete table inet bantime || warn "could not delete nftables table inet bantime"
        fi
    fi
    removed_f2b=0
    for f in /etc/fail2ban/jail.d/bantime.local /etc/fail2ban/action.d/bantime.conf              /etc/fail2ban/fail2ban.d/bantime.local; do
        if [ -e "$f" ]; then
            run rm -f "$f"
            removed_f2b=1
        fi
    done
    if [ "$removed_f2b" = "1" ] && [ "$have_systemctl" = "1" ]; then
        if systemctl is-active --quiet fail2ban 2>/dev/null; then
            say "restarting fail2ban without the Bantime jail"
            run systemctl restart fail2ban || warn "fail2ban did not restart; check \`systemctl status fail2ban\`"
        fi
    fi
    for u in $UNITS; do
        if [ -e "/etc/systemd/system/$u.service" ]; then
            run rm -f "/etc/systemd/system/$u.service"
        fi
    done
    if [ "$have_systemctl" = "1" ]; then
        run systemctl daemon-reload || true
    fi
    if [ -L "$LINK" ]; then
        run rm -f "$LINK"
    elif [ -e "$LINK" ]; then
        warn "$LINK is not a symlink; left in place"
    fi
    if [ -d "$PREFIX" ]; then
        run rm -rf "$PREFIX"
    fi
    if [ "$PURGE" = "1" ]; then
        run rm -rf "$CONF_DIR" "$STATE_DIR"
        say "removed $CONF_DIR and $STATE_DIR"
    else
        say "kept $CONF_DIR (config and salt) and $STATE_DIR; --uninstall --purge deletes them"
    fi
    say "Bantime is uninstalled"
}

if [ "$UNINSTALL" = "1" ]; then
    do_uninstall
else
    do_install
fi
