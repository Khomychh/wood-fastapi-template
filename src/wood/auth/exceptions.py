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
