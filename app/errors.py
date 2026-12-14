"""Domain errors rendered as RFC 7807-style problem details."""

from __future__ import annotations


class AppError(Exception):
    def __init__(
        self,
        status_code: int,
        code: str,
        message: str,
        headers: dict[str, str] | None = None,
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.code = code
        self.message = message
        self.headers = headers or {}


class Unauthorized(AppError):
    def __init__(self, message: str = "Authentication required") -> None:
        super().__init__(401, "unauthorized", message)


class Forbidden(AppError):
    def __init__(self, message: str = "You do not have permission to do that") -> None:
        super().__init__(403, "forbidden", message)


class NotFound(AppError):
    def __init__(self, message: str = "Resource not found") -> None:
        super().__init__(404, "not_found", message)


class Conflict(AppError):
    def __init__(self, message: str) -> None:
        super().__init__(409, "conflict", message)


class ValidationError(AppError):
    def __init__(self, message: str) -> None:
        super().__init__(422, "validation_error", message)


class TooManyRequests(AppError):
    def __init__(self, message: str, retry_after: int = 60) -> None:
        super().__init__(
            429,
            "too_many_requests",
            message,
            headers={"Retry-After": str(max(1, retry_after))},
        )
