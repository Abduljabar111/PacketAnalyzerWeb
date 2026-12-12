import json
import re
from urllib.parse import parse_qs

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import Response

router = APIRouter()
MAX_EXPORT_BYTES = 16 * 1024 * 1024


def build_download(filename: str, contents: str) -> Response:
    if not re.fullmatch(
        r"(?:packet-analyzer-devices\.(?:csv|json)|packets-[0-9TZ-]+\.json)",
        filename,
    ):
        raise HTTPException(400, "Invalid export filename.")

    if filename.endswith(".json"):
        try:
            json.loads(contents)
        except (ValueError, RecursionError):
            raise HTTPException(400, "Invalid JSON export.")
        body = contents.encode("utf-8")
        media_type = "application/json"
    else:
        body = contents.encode("utf-8-sig")
        media_type = "text/csv; charset=utf-8"

    if len(body) > MAX_EXPORT_BYTES:
        raise HTTPException(413, "Export is too large.")

    return Response(
        content=body,
        media_type=media_type,
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
        },
    )


@router.post("/api/export/download")
async def export_download(request: Request):
    host = request.headers.get("host", "")
    origin = request.headers.get("origin", "")

    if origin != f"http://{host}":
        raise HTTPException(403, "Same-origin export required.")

    content_type = request.headers.get(
        "content-type", ""
    ).split(";")[0].strip().lower()

    if content_type != "application/x-www-form-urlencoded":
        raise HTTPException(415, "Invalid export request.")

    body = bytearray()
    async for chunk in request.stream():
        if len(body) + len(chunk) > MAX_EXPORT_BYTES:
            raise HTTPException(413, "Export is too large.")
        body.extend(chunk)

    try:
        fields = parse_qs(
            body.decode("utf-8"),
            keep_blank_values=True,
            max_num_fields=2,
            strict_parsing=True,
            errors="strict",
        )
        if set(fields) != {"filename", "contents"}:
            raise ValueError()
        if any(len(values) != 1 for values in fields.values()):
            raise ValueError()
    except (ValueError, UnicodeError):
        raise HTTPException(400, "Invalid export data.")

    return build_download(
        fields["filename"][0],
        fields["contents"][0],
    )
