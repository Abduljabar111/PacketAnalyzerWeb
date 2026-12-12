import os
import tempfile
from pathlib import Path
from threading import RLock
from typing import Literal

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field, ValidationError

router = APIRouter()
lock = RLock()


class ScanRange(BaseModel):
    model_config = ConfigDict(extra="forbid")
    value: str = Field(min_length=1, max_length=128)
    enabled: bool


class Preferences(BaseModel):
    model_config = ConfigDict(extra="forbid")
    language: Literal["ar", "en"] = "en"
    theme: Literal["dark", "light"] = "dark"
    scan_ranges: list[ScanRange] = Field(
        default_factory=list, max_length=128
    )


class PreferenceUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    language: Literal["ar", "en"] | None = None
    theme: Literal["dark", "light"] | None = None
    scan_ranges: list[ScanRange] | None = Field(
        default=None, max_length=128
    )


def preferences_path() -> Path:
    root = Path(os.environ.get(
        "APPDATA", str(Path.home() / "AppData" / "Roaming")
    ))
    return root / "PacketAnalyzerWeb" / "preferences.json"


def read_preferences(path: Path) -> Preferences:
    with lock:
        try:
            if path.stat().st_size > 65536:
                return Preferences()
            return Preferences.model_validate_json(
                path.read_text(encoding="utf-8")
            )
        except (OSError, ValueError, ValidationError):
            return Preferences()


def save_preferences(
    path: Path, update: PreferenceUpdate
) -> Preferences:
    with lock:
        current = read_preferences(path).model_dump()
        current.update(update.model_dump(exclude_none=True))
        result = Preferences.model_validate(current)

        path.parent.mkdir(parents=True, exist_ok=True)
        temporary = None
        try:
            with tempfile.NamedTemporaryFile(
                mode="w",
                encoding="utf-8",
                dir=path.parent,
                prefix="preferences-",
                suffix=".tmp",
                delete=False,
            ) as file:
                temporary = Path(file.name)
                file.write(result.model_dump_json(indent=2))
                file.flush()
                os.fsync(file.fileno())

            os.replace(temporary, path)
        finally:
            if temporary is not None:
                temporary.unlink(missing_ok=True)

        return result


@router.get("/api/preferences")
async def get_preferences():
    return read_preferences(preferences_path())


@router.post("/api/preferences")
async def update_preferences(request: Request):
    if request.headers.get("origin") != (
        "http://" + request.headers.get("host", "")
    ):
        raise HTTPException(403, "Same-origin request required.")

    content_type = request.headers.get(
        "content-type", ""
    ).split(";")[0].strip().lower()

    if content_type != "application/json":
        raise HTTPException(415, "JSON request required.")

    body = bytearray()
    async for chunk in request.stream():
        if len(body) + len(chunk) > 65536:
            raise HTTPException(413, "Preferences are too large.")
        body.extend(chunk)

    try:
        update = PreferenceUpdate.model_validate_json(bytes(body))
    except ValidationError:
        raise HTTPException(400, "Invalid preferences.")

    try:
        return save_preferences(preferences_path(), update)
    except OSError:
        raise HTTPException(500, "Could not save preferences.")
