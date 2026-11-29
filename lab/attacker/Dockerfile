# Scripted SSH brute-force bots for the lab. LAB SIMULATION ONLY.
FROM python:3.12-slim
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends iproute2 \
 && rm -rf /var/lib/apt/lists/* \
 && pip install --no-cache-dir "asyncssh>=2.14,<3"
COPY lab/attacker/bots.py /bots.py
ENTRYPOINT ["python", "-u", "/bots.py"]
