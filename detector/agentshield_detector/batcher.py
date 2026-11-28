"""Dynamic micro-batching for the classifier.

Concurrent requests are queued and flushed as one forward pass when either
`max_batch` texts are waiting or `max_wait_ms` has passed since the first one
arrived. Under load this trades a few milliseconds of queueing for far fewer
forward passes; at low load the wait bound keeps latency flat.
"""

from __future__ import annotations

import asyncio
import time
from collections.abc import Callable, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Generic, TypeVar

T = TypeVar("T")


@dataclass
class _Job(Generic[T]):
    texts: Sequence[str]
    future: asyncio.Future
    enqueued: float = field(default_factory=time.perf_counter)


class MicroBatcher(Generic[T]):
    def __init__(self, fn: Callable[[list[str]], list[T]], max_batch: int = 32, max_wait_ms: float = 4.0,
                 max_queue: int = 2048):
        self._fn = fn
        self.max_batch = max_batch
        self.max_wait = max_wait_ms / 1000.0
        self._queue: asyncio.Queue[_Job[T]] = asyncio.Queue(maxsize=max_queue)
        self._pool = ThreadPoolExecutor(max_workers=1, thread_name_prefix="infer")
        self._task: asyncio.Task | None = None
        self.batches = 0
        self.items = 0

    def start(self) -> None:
        if self._task is None:
            self._task = asyncio.get_running_loop().create_task(self._run())

    async def stop(self) -> None:
        if self._task:
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass
            self._task = None
        self._pool.shutdown(wait=False, cancel_futures=True)

    def depth(self) -> int:
        return self._queue.qsize()

    async def submit(self, texts: Sequence[str]) -> list[T]:
        if not texts:
            return []
        fut = asyncio.get_running_loop().create_future()
        try:
            self._queue.put_nowait(_Job(texts, fut))
        except asyncio.QueueFull:
            raise OverloadedError("inference queue full") from None
        return await fut

    async def _run(self) -> None:
        loop = asyncio.get_running_loop()
        while True:
            first = await self._queue.get()
            jobs = [first]
            n = len(first.texts)
            deadline = first.enqueued + self.max_wait
            while n < self.max_batch:
                timeout = deadline - time.perf_counter()
                if timeout <= 0:
                    break
                try:
                    job = await asyncio.wait_for(self._queue.get(), timeout)
                except TimeoutError:
                    break
                jobs.append(job)
                n += len(job.texts)
            flat = [t for j in jobs for t in j.texts]
            try:
                results = await loop.run_in_executor(self._pool, self._fn, flat)
            except Exception as e:  # noqa: BLE001 - any model failure goes to every waiter
                for j in jobs:
                    if not j.future.done():
                        j.future.set_exception(e)
                continue
            self.batches += 1
            self.items += len(flat)
            i = 0
            for j in jobs:
                k = len(j.texts)
                if not j.future.done():
                    j.future.set_result(results[i:i + k])
                i += k


class OverloadedError(RuntimeError):
    pass
