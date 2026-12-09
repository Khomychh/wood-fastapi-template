import pytest
from limits.aio.storage import RedisStorage
from limits.storage import storage_from_string

from wood.core.rate_limit import RateLimitExceededError, check_rate_limit


def test_redis_storage_supported():
    """На проді лічильники в Redis: без limits[async-redis] застосунок не стартує"""
    storage = storage_from_string("async+redis://localhost:6379")
    assert isinstance(storage, RedisStorage)


async def test_check_rate_limit():
    """Перші три спроби проходять, четверта ні, і retry_after має розумне значення"""
    for _ in range(3):
        await check_rate_limit("3/minute", "test", "a")

    with pytest.raises(RateLimitExceededError) as exc_info:
        await check_rate_limit("3/minute", "test", "a")
    assert 0 < exc_info.value.retry_after <= 60


async def test_check_rate_limit_count_identifiers_separately():
    await check_rate_limit("1/minute", "test", "a")

    # Інші ідентифікатори мають свої лічильники, тож ці виклики проходять
    await check_rate_limit("1/minute", "test", "b")
    await check_rate_limit("1/minute", "other", "a")

    # А ліміт для першої пари справді вичерпано
    with pytest.raises(RateLimitExceededError):
        await check_rate_limit("1/minute", "test", "a")
