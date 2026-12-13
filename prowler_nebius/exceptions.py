class NebiusBaseException(Exception):
    """Base class for errors of the Nebius provider."""


class NebiusSetUpSessionError(NebiusBaseException):
    """The SDK could not be created or could not authenticate."""


class NebiusTenantError(NebiusBaseException):
    """The tenant to audit could not be determined."""


class NebiusNoProjectsError(NebiusBaseException):
    """None of the requested projects exists in the tenant."""
