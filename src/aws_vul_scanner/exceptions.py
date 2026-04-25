class ScannerError(Exception):
    pass


class CollectorError(ScannerError):
    def __init__(self, service: str, message: str):
        self.service = service
        super().__init__(f"[{service}] {message}")


class AnalyzerError(ScannerError):
    pass


class BedrockError(AnalyzerError):
    def __init__(self, message: str, model_id: str | None = None):
        self.model_id = model_id
        super().__init__(message)


class ExporterError(ScannerError):
    pass


class SessionError(ScannerError):
    def __init__(self, account_id: str, message: str):
        self.account_id = account_id
        super().__init__(f"Account {account_id}: {message}")
