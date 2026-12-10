import enum

from wood.users.models import UserModel


class Permission(enum.StrEnum):
    """Усі права системи. Нове право — новий рядок тут"""

    # Вхід в адмінку. Окреме право, щоб жодне інше (наприклад, для гравців чи студентів
    # через API) випадково не впустило людину в адмінку
    ADMIN_ACCESS = "admin.access"
    USERS_VIEW = "users.view"
    USERS_EDIT = "users.edit"
    AUDIT_VIEW = "audit.view"


def has_permission(user: UserModel, permission: Permission) -> bool:
    """Власнику можна все, решті — те, що дає група"""
    return user.is_superuser or permission in user.group.permissions
