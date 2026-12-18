"""Offset paging for list routes that return a plain array.

The array stays the response body, so existing clients keep working. The
number of matching rows is sent as the ``X-Total-Count`` header: without it a
client cannot tell a complete list from one cut off at the limit.
"""
from typing import Any, Optional

from fastapi import Response

TOTAL_HEADER = "X-Total-Count"


def paged(query: Any, response: Optional[Response], offset: int, limit: int) -> list[Any]:
    if response is not None:
        response.headers[TOTAL_HEADER] = str(query.order_by(None).count())
    return query.offset(max(0, offset)).limit(limit).all()
