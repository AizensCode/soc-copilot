"""One clock for several watch loops in one test, with no real waiting.

A sleep moves the clock to the earliest wake-up, and only once every loop is
asleep. So exactly one loop is awake at a time, and the interleaving is the
same on every run. Work handed to a thread keeps its loop awake.
"""
import asyncio
import heapq
import itertools

import pytest


class VirtualTime:
    def __init__(self, now: float = 1000.0) -> None:
        self.now, self._awake, self._order = now, 0, itertools.count()
        self._sleepers: list = []
        self._tasks: dict[str, asyncio.Task] = {}

    def __call__(self) -> float:
        return self.now

    async def sleep(self, seconds: float) -> None:
        woken = asyncio.get_running_loop().create_future()
        heapq.heappush(self._sleepers, (self.now + seconds, next(self._order), woken))
        self._awake -= 1
        self._wake_next()
        try:
            await asyncio.sleep(0)                      # always yield, so run()'s guard can fire
            await woken
        except asyncio.CancelledError:
            if woken.cancelled() or woken.cancel():     # killed in its sleep: its cleanup runs awake
                self._awake += 1
            raise

    async def sleep_or_stop(self, stop: asyncio.Event, seconds: float) -> bool:
        """Stands in for main._sleep_or_stop; a stop is noticed at the wake-up."""
        if stop.is_set():
            await asyncio.sleep(0)
            return False
        await self.sleep(seconds)
        return not stop.is_set()

    def _wake_next(self) -> None:
        while self._awake == 0 and self._sleepers:
            when, _, woken = heapq.heappop(self._sleepers)
            if not woken.done():
                self.now, self._awake = max(self.now, when), 1
                woken.set_result(None)

    async def _one(self, loop):
        self._awake += 1
        try:
            await self.sleep(0)                         # start asleep: one at a time from the first step
            return await loop
        except SystemExit as e:
            return e                                    # ends this loop, not the test's event loop
        finally:
            self._awake -= 1
            self._wake_next()

    async def run(self, **loops) -> dict:
        """Run the loops to their ends; what each returned or raised, by name."""
        self._awake += 1                                # hold the clock until every loop has started
        self._tasks = {name: asyncio.create_task(self._one(c)) for name, c in loops.items()}
        for _ in range(3):
            await asyncio.sleep(0)
        self._awake -= 1
        self._wake_next()
        async with asyncio.timeout(20):                 # real time: a loop that never ends fails, not hangs
            ends = await asyncio.gather(*self._tasks.values(), return_exceptions=True)
        for end in ends:
            if isinstance(end, pytest.fail.Exception):  # the stand-in's fuse
                raise end
        return dict(zip(loops, ends))

    async def kill(self, name: str) -> None:
        self._tasks[name].cancel()
        await asyncio.wait({self._tasks[name]})
