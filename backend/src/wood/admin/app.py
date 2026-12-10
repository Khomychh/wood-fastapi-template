import logging

from jinja2 import PackageLoader
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from starlette.middleware import Middleware
from starlette.middleware.sessions import SessionMiddleware
from starlette_admin.contrib.sqla import Admin

from wood.admin.auth import AdminAuthProvider
from wood.audit.admin import AuditLogView
from wood.core.config import settings
from wood.core.email import EmailSender
from wood.users.admin import GroupView, UserView


def create_admin(
    session_factory: async_sessionmaker[AsyncSession], email_sender: EmailSender
) -> Admin:
    # Бібліотека пише email у логи при кожному вході, а email у наших логах заборонено
    logging.getLogger("starlette_admin").setLevel(logging.ERROR)

    secret_key = settings.SECRET_KEY.get_secret_value()
    admin = Admin(
        session_factory,
        title=f"{settings.APP_NAME} Admin",
        base_url="/admin",
        auth_provider=AdminAuthProvider(),
        secret_key=secret_key,  # CSRF і flash-повідомлення
        additional_loaders=[PackageLoader("wood.admin", "templates")],
        middlewares=[
            Middleware(
                SessionMiddleware,
                secret_key=secret_key,
                session_cookie="wood_admin_session",
                # Cookie оновлюється на кожну відповідь, тож це час без дій
                max_age=settings.ADMIN_SESSION_IDLE_MINUTES * 60,
                path="/admin",
                same_site="strict",
                https_only=True,  # localhost браузери вважають безпечним, тож працює й локально
            ),
        ],
    )
    admin.add_view(UserView(email_sender))
    admin.add_view(AuditLogView())
    admin.add_view(GroupView())
    return admin
