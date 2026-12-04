import asyncio
import hashlib
import re

from fastapi import APIRouter, Query
from fastapi.responses import (
    HTMLResponse,
    PlainTextResponse,
    RedirectResponse,
    Response,
)

router = APIRouter()


@router.get("/")
async def home() -> HTMLResponse:
    digest = hashlib.md5(b"fixture").hexdigest()
    return HTMLResponse(
        f'<p>Healthy fixture {digest}</p>'
        '<a href="/items?id=1">item</a>'
        '<a href="/search?q=fixture">search</a>'
        '<a href="/redirect-in-scope">status</a>'
        '<a href="/probe/1">probe</a>'
        '<a href="/probe/1">duplicate probe</a>'
        '<a href="/missing-control">missing control</a>'
    )


@router.get("/items")
async def items(item_id: str = Query(default="1", alias="id")) -> Response:
    match = re.fullmatch(r"(\d+)(?:\s+AND\s+(\d+)\s*=\s*(\d+))?", item_id, re.IGNORECASE)
    if match is None:
        return PlainTextResponse("item not found", status_code=404)
    if match.group(2) is not None and match.group(2) != match.group(3):
        return PlainTextResponse("item not found", status_code=404)
    return PlainTextResponse(f"item {match.group(1)}")


@router.get("/search", response_class=HTMLResponse)
async def search(q: str = "") -> HTMLResponse:
    return HTMLResponse(f"<p>{q}</p>")


@router.get("/server-status")
async def server_status() -> PlainTextResponse:
    return PlainTextResponse("status: available")


@router.get("/bulk", response_class=HTMLResponse)
async def bulk() -> HTMLResponse:
    links = "".join(f'<a href="/probe/{item_id}">probe</a>' for item_id in range(500))
    return HTMLResponse(links)


@router.get("/probe/{item_id}")
async def probe(item_id: int) -> PlainTextResponse:
    return PlainTextResponse(f"probe {item_id}")


@router.get("/redirect-in-scope")
async def redirect_in_scope() -> RedirectResponse:
    return RedirectResponse("/server-status", status_code=302)


@router.get("/slow")
async def slow() -> PlainTextResponse:
    await asyncio.sleep(2)
    return PlainTextResponse("finished")
