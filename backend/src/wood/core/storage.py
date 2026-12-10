import re
import secrets
from pathlib import Path
from typing import Protocol

from anyio import to_thread
from fastapi.staticfiles import StaticFiles
from starlette.responses import Response

from wood.core.config import settings

_FOLDER_RE = re.compile(r"[a-z0-9_-]+")
_SUFFIX_RE = re.compile(r"\.[a-z0-9]+")


class FileStorage(Protocol):
    async def save(self, folder: str, data: bytes, suffix: str) -> str:
        """Зберігає файл під випадковим іменем у папці folder, повертає ключ"""
        ...

    async def read(self, key: str) -> bytes: ...

    async def delete(self, key: str) -> None: ...


class LocalFileStorage:
    def __init__(self, root: Path) -> None:
        self._root = root.resolve()

    def _path(self, key: str) -> Path:
        path = (self._root / key).resolve()
        # Захист від ключів на кшталт "../../etc/passwd"
        if not path.is_relative_to(self._root):
            raise ValueError("Ключ виходить за межі сховища")
        return path

    async def save(self, folder: str, data: bytes, suffix: str) -> str:
        if not _FOLDER_RE.fullmatch(folder) or not _SUFFIX_RE.fullmatch(suffix):
            raise ValueError("Недопустима папка або розширення")

        key = f"{folder}/{secrets.token_hex(16)}{suffix}"
        path = self._path(key)

        def write() -> None:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)

        # Диск блокує, тому в окремому потоці, щоб не зупиняти інші запити
        await to_thread.run_sync(write)
        return key

    async def read(self, key: str) -> bytes:
        return await to_thread.run_sync(self._path(key).read_bytes)

    async def delete(self, key: str) -> None:
        path = self._path(key)
        await to_thread.run_sync(lambda: path.unlink(missing_ok=True))


def get_file_storage() -> FileStorage:
    return LocalFileStorage(settings.STORAGE_DIR)


def public_url(key: str) -> str:
    return f"{settings.MEDIA_URL}{key}"


class PublicFiles(StaticFiles):
    def file_response(self, *args, **kwargs) -> Response:
        response = super().file_response(*args, **kwargs)
        response.headers["Cache-Control"] = "public, max-age=31536000, immutable"
        return response
