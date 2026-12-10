class AvatarNotSetError(Exception):
    pass


class PermissionDeniedError(Exception):
    pass


class UnknownGroupError(Exception):
    pass


class GroupAlreadyExistsError(Exception):
    pass


class ProtectedGroupError(Exception):
    """Групи user і admin не перейменовуються й не видаляються: на них спирається код"""


class GroupNotEmptyError(Exception):
    """Групу з людьми не видалити: спершу їх треба перевести в іншу"""


class DefaultGroupPermissionsError(Exception):
    """Групі нових користувачів не можна давати права: інакше їх отримав би кожен,
    хто зареєструвався"""
