from collections.abc import Awaitable, Callable
from typing import Annotated

from fastapi import Depends, Request
from sqlalchemy.ext.asyncio import AsyncSession

from wood.core.db import get_session
from wood.core.email import EmailSender, get_email_sender
from wood.core.rate_limit import check_rate_limit, client_ip
from wood.core.storage import FileStorage, get_file_storage

SessionDep = Annotated[AsyncSession, Depends(get_session)]

EmailSenderDep = Annotated[EmailSender, Depends(get_email_sender)]

FileStorageDep = Annotated[FileStorage, Depends(get_file_storage)]


def rate_limit(limit: str) -> Callable[[Request], Awaitable[None]]:
    """Ліміт запитів до endpoint з однієї IP, наприклад rate_limit("10/minute")"""

    async def dependency(request: Request) -> None:
        # Шаблон шляху, не сам шлях: /auth/oauth/{provider} - один лічильник
        route_path = request.scope["route"].path
        await check_rate_limit(limit, route_path, client_ip(request))

    return dependency
