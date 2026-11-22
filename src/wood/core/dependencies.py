from typing import Annotated

from fastapi import Depends
from sqlalchemy.ext.asyncio import AsyncSession

from wood.core.db import get_session
from wood.core.email import EmailSender, get_email_sender

SessionDep = Annotated[AsyncSession, Depends(get_session)]

EmailSenderDep = Annotated[EmailSender, Depends(get_email_sender)]
