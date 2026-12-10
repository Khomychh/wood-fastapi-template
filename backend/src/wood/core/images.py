from io import BytesIO

from anyio import to_thread
from PIL import Image, ImageOps, UnidentifiedImageError
from pillow_heif import register_heif_opener

from wood.core.config import settings

# Додає HEIC/HEIF (фото з iPhone) до форматів, які відкриває Pillow
register_heif_opener()

# Pillow не пробуватиме інші формати, навіть якщо їх знає
_ALLOWED_FORMATS = ["JPEG", "PNG", "WEBP", "HEIF"]
_WEBP_QUALITY = 80


class InvalidImageError(Exception):
    """Файл не є допустимою картинкою або перевищує ліміти"""


async def process_image(data: bytes, max_size: int) -> bytes:
    """Перевіряє картинку, вписує в max_size×max_size і повертає WebP без метаданих"""
    # Pillow навантажує процесор - в окремому потоці
    return await to_thread.run_sync(_process, data, max_size)


def _process(data: bytes, max_size: int) -> bytes:
    if len(data) > settings.IMAGE_MAX_BYTES:
        raise InvalidImageError("Файл завеликий")

    try:
        with Image.open(BytesIO(data), formats=_ALLOWED_FORMATS) as image:
            if image.width * image.height > settings.IMAGE_MAX_PIXELS:
                raise InvalidImageError("Забагато пікселів")

            # Фото з телефона "лежить на боці", а поворот записано в EXIF.
            # Повертаємо по-справжньому, бо EXIF далі відкидаємо
            image = ImageOps.exif_transpose(image)

            # Палітра, ч/б, CMYK тощо -> RGB(A), щоб зменшення було якісним
            if image.mode not in ("RGB", "RGBA"):
                image = image.convert("RGBA" if image.has_transparency_data else "RGB")

            # Вписує в квадрат зі збереженням пропорцій, ніколи не збільшує
            image.thumbnail((max_size, max_size))

            output = BytesIO()
            # Без exif=... WebP не містить метаданих (GPS, модель камери)
            image.save(output, "WEBP", quality=_WEBP_QUALITY)
            return output.getvalue()
    except (UnidentifiedImageError, Image.DecompressionBombError, OSError) as error:
        # Не картинка, не дозволений формат або пошкоджений файл
        raise InvalidImageError("Некоректна картинка") from error
