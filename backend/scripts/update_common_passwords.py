"""Оновлює src/wood/auth/common_passwords.txt — список поширених паролів з витоків.

Запуск: uv run python scripts/update_common_passwords.py
Потрібен після зміни MIN_PASSWORD_LENGTH: у файлі лише паролі, не коротші за мінімум.
"""

from pathlib import Path

import httpx

from wood.auth.passwords import MIN_PASSWORD_LENGTH

# Список NCSC: 100 тис. найчастіших паролів з реальних витоків (через SecLists)
SOURCE_URL = (
    "https://raw.githubusercontent.com/danielmiessler/SecLists/master/"
    "Passwords/Common-Credentials/100k-most-used-passwords-NCSC.txt"
)
TARGET = Path(__file__).parents[1] / "src" / "wood" / "auth" / "common_passwords.txt"


def main() -> None:
    response = httpx.get(SOURCE_URL, timeout=30)
    response.raise_for_status()
    # Коротші за мінімум і так відсіє перевірка довжини.
    # casefold — порівняння без регістру, dict.fromkeys прибирає повтори й зберігає порядок
    passwords = dict.fromkeys(
        line.casefold()
        for line in response.text.splitlines()
        if len(line) >= MIN_PASSWORD_LENGTH
    )
    TARGET.write_text("\n".join(passwords) + "\n", encoding="utf-8", newline="\n")
    print(f"{len(passwords)} passwords >= {MIN_PASSWORD_LENGTH} chars -> {TARGET}")


if __name__ == "__main__":
    main()
