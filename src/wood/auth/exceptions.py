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
