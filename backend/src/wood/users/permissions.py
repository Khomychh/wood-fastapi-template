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


def has_admin_access(user: UserModel) -> bool:
    """Персонал: власник або група з правом входу в адмінку"""
    return has_permission(user, Permission.ADMIN_ACCESS)


def can_manage_user(admin: UserModel, user: UserModel) -> bool:
    """Чи може адмін змінювати цього користувача в адмінці.

    Потрібне право users.edit. Власника системи — ні: ним керує лише CLI.
    Інший персонал — лише власник. Звідси ж випливає, що себе змінити не можна
    """
    if user.is_superuser or not has_permission(admin, Permission.USERS_EDIT):
        return False
    return admin.is_superuser or not has_admin_access(user)
