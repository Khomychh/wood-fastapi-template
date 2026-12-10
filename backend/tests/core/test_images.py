from io import BytesIO

import pytest
from PIL import Image

from wood.core.config import settings
from wood.core.images import InvalidImageError, process_image

ORIENTATION_TAG = 0x0112
MAKE_TAG = 0x010F
MODEL_TAG = 0x0110
ROTATE_90 = 6  # EXIF: щоб показати правильно, поверни на 90° за годинниковою


def make_image(
    size: tuple[int, int],
    image_format: str,
    mode: str = "RGB",
    color: object = "red",
    **save_params: object,
) -> bytes:
    output = BytesIO()
    Image.new(mode, size, color).save(output, image_format, **save_params)
    return output.getvalue()


def open_result(data: bytes) -> Image.Image:
    return Image.open(BytesIO(data))


async def test_result_is_webp():
    result = await process_image(make_image((40, 20), "PNG"), max_size=512)

    assert open_result(result).format == "WEBP"


async def test_fits_into_box_keeping_proportions():
    result = await process_image(make_image((400, 200), "JPEG"), max_size=100)

    assert open_result(result).size == (100, 50)


async def test_small_image_is_not_enlarged():
    result = await process_image(make_image((50, 20), "JPEG"), max_size=512)

    assert open_result(result).size == (50, 20)


async def test_exif_is_removed():
    exif = Image.Exif()
    exif[MAKE_TAG] = "SecretPhone"
    exif[MODEL_TAG] = "Model X"
    data = make_image((40, 20), "JPEG", exif=exif.tobytes())

    result = open_result(await process_image(data, max_size=512))

    assert dict(result.getexif()) == {}
    assert "exif" not in result.info


async def test_exif_orientation_is_applied():
    exif = Image.Exif()
    exif[ORIENTATION_TAG] = ROTATE_90
    # Пікселі лежать "боком": 400×200, але EXIF каже повернути
    data = make_image((400, 200), "JPEG", exif=exif.tobytes())

    result = await process_image(data, max_size=100)

    assert open_result(result).size == (50, 100)


async def test_grayscale_stays_gray():
    data = make_image((20, 20), "PNG", mode="L", color=120)

    result = open_result(await process_image(data, max_size=512)).convert("RGB")

    red, green, blue = result.getpixel((10, 10))
    # WebP стискає з втратами, тож допускаємо похибку в кілька одиниць
    assert max(red, green, blue) - min(red, green, blue) <= 2


async def test_transparency_is_kept():
    data = make_image((20, 20), "PNG", mode="RGBA", color=(255, 0, 0, 0))

    result = await process_image(data, max_size=512)

    assert open_result(result).mode == "RGBA"


async def test_heic_is_accepted():
    # pillow-heif зареєстровано в wood.core.images, тож Pillow вміє писати HEIF
    data = make_image((40, 20), "HEIF")

    result = await process_image(data, max_size=512)

    assert open_result(result).size == (40, 20)


async def test_too_many_bytes_rejected(monkeypatch):
    data = make_image((40, 20), "PNG")
    monkeypatch.setattr(settings, "IMAGE_MAX_BYTES", len(data) - 1)

    with pytest.raises(InvalidImageError):
        await process_image(data, max_size=512)


async def test_decompression_bomb_rejected():
    # 8000×8000 = 64 Мп, але одноколірний PNG важить лише кілька КБ
    data = make_image((8000, 8000), "PNG", mode="1", color=0)
    assert len(data) < settings.IMAGE_MAX_BYTES

    with pytest.raises(InvalidImageError):
        await process_image(data, max_size=512)


async def test_not_an_image_rejected():
    with pytest.raises(InvalidImageError):
        await process_image(b"definitely not an image", max_size=512)


async def test_not_allowed_format_rejected():
    data = make_image((40, 20), "GIF")

    with pytest.raises(InvalidImageError):
        await process_image(data, max_size=512)


async def test_truncated_image_rejected():
    data = make_image((400, 400), "JPEG", color="blue")

    with pytest.raises(InvalidImageError):
        await process_image(data[: len(data) // 2], max_size=512)
