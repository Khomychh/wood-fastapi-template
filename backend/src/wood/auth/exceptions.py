class UserAlreadyExistsError(Exception):
    pass


class InvalidCredentialsError(Exception):
    pass


class InactiveUserError(Exception):
    pass


class EmailNotVerifiedError(Exception):
    pass


class EmailAlreadyVerifiedError(Exception):
    pass


class InvalidEmailTokenError(Exception):
    pass


class PasswordNotSetError(Exception):
    pass


class MfaNotEnabledError(Exception):
    pass


class MfaSetupRequiredError(Exception):
    """Підтвердження без попереднього /mfa/setup (немає нового секрету)"""


class InvalidMfaCodeError(Exception):
    pass


class PermissionDeniedError(Exception):
    pass


class MfaRequiredError(Exception):
    """Персоналу без увімкненої MFA доступ закрито (STAFF_REQUIRE_MFA)"""


class RegistrationClosedError(Exception):
    """Самостійна реєстрація вимкнена (REGISTRATION_OPEN=false)"""


class InviteNotPendingError(Exception):
    """Запрошення вже прийняте: у користувача є пароль або підтверджений email"""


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
