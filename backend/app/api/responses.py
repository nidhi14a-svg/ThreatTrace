def success(data: dict | list | None, message: str | None = None) -> dict:
    body: dict = {"success": True, "data": data}
    if message is not None:
        body["message"] = message
    return body


def failure(message: str, errors: list | None = None) -> dict:
    body: dict = {"success": False, "data": None, "message": message}
    if errors:
        body["errors"] = errors
    return body
