from sqlalchemy.ext.asyncio import AsyncSession

from wood.models import RefreshTokenModel
from wood.schemas.auth import TokenPair
from wood.security.tokens import create_access_token, create_refresh_token


async def issue_tokens(session: AsyncSession, user_id: int) -> TokenPair:
    """Видає пару токенів і зберігає jti refresh-токена в БД."""
    refresh_token, claims = create_refresh_token(user_id)
    session.add(
        RefreshTokenModel(jti=claims.jti, user_id=user_id, expires_at=claims.expires_at)
    )
    await session.commit()

    access_token = create_access_token(user_id)
    return TokenPair(access_token=access_token, refresh_token=refresh_token)
