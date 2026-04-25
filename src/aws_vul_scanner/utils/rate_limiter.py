from __future__ import annotations

import asyncio
from collections.abc import Callable, Coroutine
from typing import Any, TypeVar

T = TypeVar("T")


class RateLimiter:
    def __init__(self, max_concurrent: int = 5):
        self._semaphore = asyncio.Semaphore(max_concurrent)

    async def execute(self, coro: Coroutine[Any, Any, T]) -> T:
        async with self._semaphore:
            return await coro

    async def map(
        self,
        fn: Callable[..., Coroutine[Any, Any, T]],
        items: list[Any],
    ) -> list[T]:
        tasks = [self.execute(fn(item)) for item in items]
        return await asyncio.gather(*tasks)
