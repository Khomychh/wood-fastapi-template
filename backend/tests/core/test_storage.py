import re

import pytest
from starlette.applications import Starlette
from starlette.routing import Mount
from starlette.testclient import TestClient

from wood.core.storage import LocalFileStorage, PublicFiles


@pytest.fixture
def storage(tmp_path):
    return LocalFileStorage(tmp_path / "storage")


async def test_save_then_read_returns_same_bytes(storage):
    data = b"\x89PNG\x00 bytes"

    key = await storage.save("avatars", data, ".png")

    assert await storage.read(key) == data


async def test_save_returns_folder_random_name_and_suffix(storage):
    key = await storage.save("avatars", b"data", ".webp")

    assert re.fullmatch(r"avatars/[0-9a-f]{32}\.webp", key)


async def test_save_never_reuses_name(storage):
    first = await storage.save("avatars", b"one", ".webp")
    second = await storage.save("avatars", b"two", ".webp")

    assert first != second
    assert await storage.read(first) == b"one"


async def test_delete_removes_file(storage):
    key = await storage.save("avatars", b"data", ".webp")

    await storage.delete(key)

    with pytest.raises(FileNotFoundError):
        await storage.read(key)


async def test_delete_missing_file_is_ok(storage):
    await storage.delete("avatars/missing.webp")


@pytest.mark.parametrize("folder", ["", "../etc", "a/b", "Avatars", "avatars."])
async def test_save_rejects_bad_folder(storage, folder):
    with pytest.raises(ValueError):
        await storage.save(folder, b"data", ".webp")


@pytest.mark.parametrize("suffix", ["", "webp", ".", "./x", ".we/bp"])
async def test_save_rejects_bad_suffix(storage, suffix):
    with pytest.raises(ValueError):
        await storage.save("avatars", b"data", suffix)


@pytest.mark.parametrize("key", ["../outside.txt", "avatars/../../outside.txt"])
async def test_key_outside_root_is_rejected(storage, tmp_path, key):
    outside = tmp_path / "outside.txt"
    outside.write_bytes(b"secret")

    with pytest.raises(ValueError):
        await storage.read(key)
    with pytest.raises(ValueError):
        await storage.delete(key)

    assert outside.read_bytes() == b"secret"


def test_public_files_are_cached_forever(tmp_path):
    (tmp_path / "a.webp").write_bytes(b"data")
    app = Starlette(routes=[Mount("/media", PublicFiles(directory=tmp_path))])

    r = TestClient(app).get("/media/a.webp")

    assert r.status_code == 200
    assert r.headers["content-type"] == "image/webp"
    assert "immutable" in r.headers["cache-control"]
