# Деплой

Продакшн — один VPS з Docker: Caddy (HTTPS), застосунок, Postgres і Redis у `compose.yml`.
Назовні відкриті лише 80 і 443; БД, Redis і застосунок доступні тільки всередині мережі compose.
Усі команди `docker compose` нижче — з папки `deploy/`.

## Підготовка сервера
1. VPS з Ubuntu/Debian, вхід по SSH-ключу. Працювати краще не від root, а від окремого
   користувача в групі `docker`.
2. Docker з Compose: `curl -fsSL https://get.docker.com | sh`, потім
   `sudo usermod -aG docker $USER` і перелогінитись.
3. Firewall: SSH, 80 і 443.
   ```
   sudo ufw allow OpenSSH
   sudo ufw allow 80/tcp
   sudo ufw allow 443
   sudo ufw enable
   ```
   Порти, які публікує Docker, обходять ufw, тож закритим лишається лише те, чого немає
   в `ports:`. У `compose.yml` порти публікує тільки Caddy.
4. DNS: запис `A` (і `AAAA` для IPv6) домену на IP сервера. Без нього Caddy не отримає сертифікат.

## Перше розгортання
```
git clone <репозиторій> app && cd app/deploy
cp .env.example .env
```
У `.env` вкажи `DOMAIN`, SMTP і згенеруй секрети командами з коментарів. `POSTGRES_PASSWORD`
задається один раз: після першого запуску Postgres зберігає його в томі й нове значення
в `.env` уже не підхопить.

```
docker compose up -d --build
docker compose ps
```
Порядок старту: БД і Redis → міграції → застосунок → Caddy. `migrate` має бути
`Exited (0)`, решта — `Up` / `healthy`. Перевір `https://<домен>/api/users/me`: має бути 401.

## Перший адмін
```
docker compose exec api wood create_superuser --email you@example.com
```
Пароль запитується двічі з клавіатури. Адмінка — `https://<домен>/admin`, але спершу власнику
треба ввімкнути MFA через API (фронтенд або вручну через `/api/auth/mfa/setup` і `/confirm`):
без MFA персонал до адмінки не допускається.

## Оновлення
```
cd app && git pull
cd deploy && docker compose up -d --build
```
Образ перезбирається, `migrate` застосовує нові міграції, і лише після цього стартує нова
версія застосунку. Якщо міграція впала, застосунок не оновиться: дивись
`docker compose logs migrate`. Перед оновленням з міграціями варто зробити бекап.

## Бекапи БД
`./backup.sh` робить стиснений дамп у `deploy/backups/` і видаляє копії, старші
за 14 днів (`KEEP_DAYS`). Щоденний запуск о 3:00 через `crontab -e`:
```
0 3 * * * /home/<user>/app/deploy/backup.sh >> /home/<user>/app/deploy/backups/backup.log 2>&1
```
Копії на тому ж сервері не рятують, якщо зникне сам сервер: регулярно забирай їх кудись
ще (інший сервер, об'єктне сховище, хоча б `scp` на свій комп'ютер).

Відновлення з копії (застосунок на цей час зупиняється, поточні дані замінюються):
```
docker compose stop api
docker compose exec -T db pg_restore -U wood -d wood --clean --if-exists --no-owner < backups/<файл>.dump
docker compose start api
```
Відновлення варто колись перевірити заздалегідь: бекап, з якого не вийшло відновитися, — не бекап.

## Діагностика
- Статус сервісів: `docker compose ps`
- Логи (JSON): `docker compose logs -f api`, а також `caddy`, `migrate`, `db`
- Сертифікат не отримується: домен не вказує на сервер або закриті 80/443 — дивись `docker compose logs caddy`
- Перезапуск застосунку: `docker compose restart api`

## Що лежить у томах
`pgdata` — дані БД, `caddy_data` — сертифікати. `docker compose down` їх не чіпає,
а `docker compose down -v` видаляє разом з усіма даними.
