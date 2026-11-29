"""The tarpit holds clients, never sends an SSH banner, and cannot be exhausted."""
import asyncio
import random

from bantime.tarpit import Tarpit, banner_line


def test_banner_lines_never_look_like_ssh_version():
    rng = random.Random(1)
    for _ in range(5000):
        line = banner_line(rng, 32)
        assert not line.startswith(b"SSH-") and line.endswith(b"\r\n") and len(line) <= 34


async def _scenario():
    t = Tarpit(bind="127.0.0.1", port=0, max_clients=3, max_per_source=2, delay=0.05, line_max=16)
    t._server = await asyncio.start_server(t.handle, "127.0.0.1", 0)
    port = t._server.sockets[0].getsockname()[1]
    conns = []
    for _ in range(4):
        conns.append(await asyncio.open_connection("127.0.0.1", port))
        await asyncio.sleep(0.05)
    await asyncio.sleep(0.3)
    snap = t.snapshot()
    # one source (127.0.0.1): only 2 held, the other 2 are cut off at once
    data = await asyncio.wait_for(conns[0][0].read(64), 1)
    closed_fast = await asyncio.wait_for(conns[3][0].read(64), 1)
    for _r, w in conns:
        w.close()
    for _ in range(60):  # the tarpit notices a closed client on its next write
        await asyncio.sleep(0.1)
        if t.snapshot()["open_sockets"] == 0:
            break
    after = t.snapshot()
    t._server.close()
    return snap, data, closed_fast, after


def test_caps_and_drip():
    snap, data, closed_fast, after = asyncio.run(_scenario())
    assert snap["open_sockets"] == 2 and snap["rejected_per_source"] == 2
    assert snap["peak_open_sockets"] == 2 and snap["source"] == "host"
    assert data and not data.startswith(b"SSH-")
    assert closed_fast == b""
    assert after["open_sockets"] == 0 and after["closed"] == 2


async def _global_cap():
    t = Tarpit(bind="127.0.0.1", port=0, max_clients=2, max_per_source=100, delay=1)
    t._server = await asyncio.start_server(t.handle, "127.0.0.1", 0)
    port = t._server.sockets[0].getsockname()[1]
    conns = [await asyncio.open_connection("127.0.0.1", port) for _ in range(5)]
    await asyncio.sleep(0.3)
    snap = t.snapshot()
    for _r, w in conns:
        w.close()
    t._server.close()
    return snap


def test_global_cap():
    snap = asyncio.run(_global_cap())
    assert snap["open_sockets"] == 2 and snap["rejected_full"] == 3
    assert "addresses" not in str(snap) and "127.0.0.1" not in str(snap)
