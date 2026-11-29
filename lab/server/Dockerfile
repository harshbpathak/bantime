# A small Linux "server" for the lab: real sshd, real fail2ban, real nftables, and Bantime
# installed from this repository exactly as on a real host (pip install, then `bantime init`).
FROM debian:bookworm-slim

RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      openssh-server fail2ban nftables rsyslog python3 python3-venv python3-pip \
      git ca-certificates iproute2 procps curl \
 && rm -rf /var/lib/apt/lists/*

# Dependencies first so code edits rebuild quickly.
RUN python3 -m venv /opt/bantime \
 && /opt/bantime/bin/pip install --no-cache-dir "flagsmith>=6.7,<7" "requests>=2.31"

COPY pyproject.toml README.md LICENSE /src/
COPY src /src/src
RUN /opt/bantime/bin/pip install --no-cache-dir --no-deps /src \
 && ln -sf /opt/bantime/bin/bantime /usr/local/bin/bantime

COPY lab/server/rsyslog.conf /etc/rsyslog.conf
COPY lab/server/sshd_lab.conf /etc/ssh/sshd_config.d/lab.conf
COPY lab/server/entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh && mkdir -p /run/sshd

EXPOSE 22
ENTRYPOINT ["/entrypoint.sh"]
