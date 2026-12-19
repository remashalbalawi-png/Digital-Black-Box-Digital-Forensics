from typing import Any

from fastapi import HTTPException


def api_error(
    status_code: int,
    code: str,
    message: str,
    *,
    field: str | None = None,
    meta: dict[str, Any] | None = None,
) -> HTTPException:
    detail: dict[str, Any] = {"code": code, "message": message}
    if field:
        detail["field"] = field
    if meta:
        detail["meta"] = meta
    return HTTPException(status_code=status_code, detail=detail)
