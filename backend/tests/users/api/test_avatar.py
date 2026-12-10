from io import BytesIO

import pytest
from PIL import Image

from tests.helpers import assert_error, assert_unauthorized
from wood.core.config import settings
from wood.core.storage import LocalFileStorage, get_file_storage
from wood.main import app

URL = "/users/me/avatar"


@pytest.fixture
def storage(tmp_path) -> LocalFileStorage:
    storage = LocalFileStorage(tmp_path)
    app.dependency_overrides[get_file_storage] = lambda: storage
    return storage


def png(size: tuple[int, int] = (40, 20)) -> bytes:
    output = BytesIO()
    Image.new("RGB", size, "red").save(output, "PNG")
    return output.getvalue()


async def upload(client, headers, data: bytes):
    return await client.put(
        URL, headers=headers, files={"file": ("a.png", data, "image/png")}
    )


def key_from_url(url: str) -> str:
    return url.removeprefix(settings.MEDIA_URL)


async def test_upload_saves_webp(client, auth_headers, storage):
    r = await upload(client, auth_headers, png())

    assert r.status_code == 200
    url = r.json()["avatar_url"]
    assert url.startswith(f"{settings.MEDIA_URL}avatars/")
    saved = await storage.read(key_from_url(url))
    assert Image.open(BytesIO(saved)).format == "WEBP"


async def test_me_shows_avatar_url(client, auth_headers, storage):
    r = await client.get("/users/me", headers=auth_headers)
    assert r.json()["avatar_url"] is None

    url = (await upload(client, auth_headers, png())).json()["avatar_url"]

    r = await client.get("/users/me", headers=auth_headers)
    assert r.json()["avatar_url"] == url


async def test_replace_deletes_old_file(client, auth_headers, storage):
    old_url = (await upload(client, auth_headers, png())).json()["avatar_url"]

    new_url = (await upload(client, auth_headers, png())).json()["avatar_url"]

    assert new_url != old_url
    with pytest.raises(FileNotFoundError):
        await storage.read(key_from_url(old_url))
    await storage.read(key_from_url(new_url))


async def test_delete_removes_file(client, auth_headers, storage):
    url = (await upload(client, auth_headers, png())).json()["avatar_url"]

    r = await client.delete(URL, headers=auth_headers)

    assert r.status_code == 204
    with pytest.raises(FileNotFoundError):
        await storage.read(key_from_url(url))
    r = await client.get("/users/me", headers=auth_headers)
    assert r.json()["avatar_url"] is None


async def test_delete_without_avatar(client, auth_headers, storage):
    r = await client.delete(URL, headers=auth_headers)

    assert r.status_code == 204


async def test_invalid_image_rejected(client, auth_headers, storage, tmp_path):
    r = await upload(client, auth_headers, b"not an image")

    assert_error(r, 422, "invalid_image")
    assert not (tmp_path / "avatars").exists()


async def test_requires_login(client, storage):
    assert_unauthorized(await upload(client, {}, png()))
    assert_unauthorized(await client.delete(URL))
