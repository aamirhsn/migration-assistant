"""Domain errors. The API layer maps these to HTTP status codes."""


class AssuranceError(Exception):
    status_code = 500
    code = "internal_error"

    def __init__(self, message: str, **details):
        super().__init__(message)
        self.message = message
        self.details = details


class NotFound(AssuranceError):
    status_code = 404
    code = "not_found"


class ValidationFailed(AssuranceError):
    status_code = 422
    code = "validation_failed"


class PolicyViolation(AssuranceError):
    status_code = 403
    code = "policy_violation"


class Conflict(AssuranceError):
    status_code = 409
    code = "conflict"


class UpstreamError(AssuranceError):
    """An AWS or Bedrock call failed."""

    status_code = 502
    code = "upstream_error"
