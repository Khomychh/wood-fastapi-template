import logging
import math
import time

from fastapi import Request, status
from fastapi.responses import JSONResponse
from limits import parse
from limits.aio.strategies import MovingWindowRateLimiter
from limits.storage import storage_from_string

from wood.core.config import settings

logger = logging.getLogger(__name__)

storage = storage_from_string(settings.RATE_LIMIT_STORAGE_URL)
_limiter = MovingWindowRateLimiter(storage)


class RateLimitExceededError(Exception):
    def __init__(self, scope: str, retry_after: int) -> None:
        super().__init__(f"Rate limit exceeded. Retry after {retry_after} s.")
        self.scope = scope
        self.retry_after = retry_after


async def check_rate_limit(limit: str, *identifiers: str) -> None:
    """Рахує спробу. Якщо ліміт вичерпано, кидає RateLimitExceededError

    limit — рядок на кшталт "5/minute", identifiers — що рахується разом
    (endpoint і IP, endpoint і email тощо).
    """
    item = parse(limit)
    if await _limiter.hit(item, *identifiers):
        return
    # Далі, якщо ліміт вичерпано
    stats = await _limiter.get_window_stats(item, *identifiers)
    raise RateLimitExceededError(
        identifiers[0], max(1, math.ceil(stats.reset_time - time.time()))
    )


def client_ip(request: Request) -> str:
    # За проксі тут адреса проксі, якщо uvicorn їй не довіряє (FORWARDED_ALLOW_IPS)
    return request.client.host if request.client else "unknown"


async def rate_limit_exceeded_handler(
    request: Request, exc: RateLimitExceededError
) -> JSONResponse:
    logger.warning(
        "Rate limit exceeded",
        extra={"path": request.url.path, "scope": exc.scope, "ip": client_ip(request)},
    )
    return JSONResponse(
        status_code=status.HTTP_429_TOO_MANY_REQUESTS,
        content={"detail": "Too many requests", "code": "rate_limited"},
        headers={"Retry-After": str(exc.retry_after)},
    )
