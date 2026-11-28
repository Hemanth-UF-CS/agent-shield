import asyncio
import threading

import pytest

from agentshield_detector.batcher import MicroBatcher, OverloadedError


def recording_fn(calls):
    def fn(texts):
        calls.append(list(texts))
        return [t.upper() for t in texts]
    return fn


async def test_results_align_with_inputs():
    calls = []
    b = MicroBatcher(recording_fn(calls), max_batch=8, max_wait_ms=5)
    b.start()
    try:
        out = await b.submit(["a", "b", "c"])
        assert out == ["A", "B", "C"]
    finally:
        await b.stop()


async def test_concurrent_requests_are_coalesced():
    calls = []
    b = MicroBatcher(recording_fn(calls), max_batch=64, max_wait_ms=20)
    b.start()
    try:
        results = await asyncio.gather(*(b.submit([f"t{i}"]) for i in range(20)))
        assert [r[0] for r in results] == [f"T{i}" for i in range(20)]
        # 20 single-text requests inside one wait window -> far fewer passes
        assert len(calls) < 5
        assert b.items == 20
    finally:
        await b.stop()


async def test_max_batch_bounds_each_forward_pass():
    calls = []
    b = MicroBatcher(recording_fn(calls), max_batch=4, max_wait_ms=50)
    b.start()
    try:
        await asyncio.gather(*(b.submit([str(i)]) for i in range(12)))
        assert all(len(c) <= 4 for c in calls)
    finally:
        await b.stop()


async def test_low_load_does_not_wait_for_a_full_batch():
    b = MicroBatcher(lambda t: t, max_batch=1000, max_wait_ms=10)
    b.start()
    try:
        loop = asyncio.get_running_loop()
        t0 = loop.time()
        await b.submit(["x"])
        assert loop.time() - t0 < 0.5
    finally:
        await b.stop()


async def test_errors_propagate_to_every_waiter_and_batcher_survives():
    state = {"fail": True}

    def fn(texts):
        if state["fail"]:
            raise RuntimeError("model crashed")
        return texts

    b = MicroBatcher(fn, max_batch=8, max_wait_ms=10)
    b.start()
    try:
        results = await asyncio.gather(b.submit(["a"]), b.submit(["b"]), return_exceptions=True)
        assert all(isinstance(r, RuntimeError) for r in results)
        state["fail"] = False
        assert await b.submit(["c"]) == ["c"]
    finally:
        await b.stop()


async def test_queue_full_raises_overloaded():
    gate = threading.Event()

    def slow(texts):
        gate.wait(2)
        return texts

    b = MicroBatcher(slow, max_batch=1, max_wait_ms=0, max_queue=2)
    b.start()
    try:
        first = asyncio.ensure_future(b.submit(["busy"]))
        await asyncio.sleep(0.05)  # worker is now blocked inside slow()
        pending = [asyncio.ensure_future(b.submit([str(i)])) for i in range(2)]
        await asyncio.sleep(0)
        with pytest.raises(OverloadedError):
            await b.submit(["overflow"])
        gate.set()
        await asyncio.gather(first, *pending)
    finally:
        gate.set()
        await b.stop()


async def test_empty_submit_returns_immediately():
    b = MicroBatcher(lambda t: t)
    assert await b.submit([]) == []
