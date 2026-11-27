class AppError(Exception):
    """Error that can be returned to API clients without internal details."""

    def __init__(self, message: str, status_code: int = 400) -> None:
        super().__init__(message)
        self.message = message
        self.status_code = status_code


class UploadRejected(AppError):
    """The uploaded archive failed a safety check."""


class ScanNotFoundError(AppError):
    def __init__(self) -> None:
        super().__init__("Scan not found.", 404)


class ReportNotReadyError(AppError):
    def __init__(self, status: str) -> None:
        super().__init__(f"Report is not available while the scan is {status}.", 409)


class PersistenceError(AppError):
    def __init__(self) -> None:
        super().__init__("Database is unavailable.", 503)
