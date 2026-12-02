"""API errors returned to upload clients."""


class ApiError(Exception):
    def __init__(self,
                 status: int,
                 error: str,
                 message: str,
                 *,
                 limit: str | None = None,
                 records: int | None = None,
                 rate: str | None = None,
                 parent: str | None = None):
        super().__init__(message)
        self.status = status
        self.error = error
        self.message = message
        # Syslog only. ``as_dict`` is the HTTP body and does not include these.
        self.limit = limit
        self.records = records
        self.rate = rate
        self.parent = parent

    def as_dict(self) -> dict:
        return {"error": self.error, "message": self.message}
