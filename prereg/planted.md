# Pre-registered prediction: PLANTED positive control

Written and committed before `uv run python lab/run.py planted` was run. The git tag
`prereg-planted` points at the commit that adds this file, and the tag message holds the
SHA-256 of this file, so anyone can check the prediction was not edited after the result.

Everything here is a LAB SIMULATION with PLANTED bots. It tests the instrument (does the
Bantime and Flagsmith pipeline detect an effect that is known to be there), not real attackers.

## What runs

- Command: `uv run python lab/run.py planted`, on code at commit `17dc874` plus this file. The
  only uncommitted lab changes in the working tree make the board's host port configurable
  (`BT_BOARD_PORT`). They do not touch the bots, the hosts or the experiment.
- Flagsmith environment `Planted`, main experiment only, flag `bantime_ssh_offender_policy`,
  unit one IP, arms `ban_10m` (control), `ban_24h`, `tarpit`.
- Hosts `edge-1` and `edge-2`. The only attackers are the `reactive` cohort
  (`lab/docker-compose.yml`): 40 /24 networks × 8 addresses = 320 addresses, seed 14,
  returning every 8 lab hours, `--planted-seconds 600` (60 lab hours at time scale 360).
- How they react, from `reactive_verdict` in `lab/attacker/bots.py`, judged only from what
  each bot sees on the wire:
  - Leaves for good after an unbroken run of dropped connects at least 2 lab hours long.
    A 10-minute ban never lasts that long; a 24-hour ban does.
  - Leaves for good after 0.5 lab hours spent stuck waiting for an SSH handshake (the tarpit).
  - 20 % of addresses (drawn from the seed, never from the arm) are stubborn and return
    whatever happens.

## Primary metric

`returned` (Occurrence): the address knocks again at least 24 lab hours after its first
exposure. Lower is better. Numbers are read from Flagsmith's experiment results as
Flagsmith reports them.

## Prediction

1. Direction: the share returned in `ban_24h` and in `tarpit` is lower than in `ban_10m`.
2. Size, as rough expectations rather than pass/fail thresholds: `ban_10m` near the top (most
   enrolled addresses come back after a 10-minute ban); `ban_24h` and `tarpit` near the 20 %
   stubborn floor.
3. Enrolment: each arm gets about a third of the addresses that trip the jail, which should
   clear Flagsmith's 50-identity floor per arm.

## Decision rule, fixed now

- **Detected**: for both `ban_24h` and `tarpit`, Flagsmith reports a result against `ban_10m`
  whose 95 % interval lies entirely on the side of fewer returns.
- **Partly detected**: this holds for one treatment arm only.
- **Not detected**: Flagsmith reports an interval that includes no difference, or one on the
  side of more returns. That would be a failure of the instrument, and it will be reported
  as one.
- **No verdict**: if Flagsmith computes no inference, the README says "Flagsmith returned null."
  The raw counts per arm are shown beside it, but the control is not counted as detected.

Whatever the outcome, the numbers are pasted exactly as Flagsmith gives them, labelled
PLANTED, LAB SIMULATION.
