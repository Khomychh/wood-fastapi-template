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
5. Годинник: `timedatectl` має показувати `System clock synchronized: yes`. Коди MFA
   залежать від часу, і з годинником, що відстає, вони перестануть підходити.
   Якщо `no`: `sudo timedatectl set-ntp true`.
6. Журнал (journald), куди Docker пише логи контейнерів: зберігати на диску й обмежити
   розміром, а собі дати право його читати.
   ```
   sudo mkdir -p /etc/systemd/journald.conf.d
   printf '[Journal]\nStorage=persistent\nSystemMaxUse=1G\n' | sudo tee /etc/systemd/journald.conf.d/size.conf
   sudo systemctl restart systemd-journald
   sudo usermod -aG systemd-journal $USER
   ```
   Коли журнал досягає 1 ГБ, найстаріші записи видаляються.

## Перше розгортання
```
git clone <репозиторій> app && cd app/deploy
cp .env.example .env
```
У `.env` вкажи `DOMAIN`, SMTP і згенеруй секрети командами з коментарів. `POSTGRES_PASSWORD`
задається один раз: після першого запуску Postgres зберігає його в томі й нове значення
в `.env` уже не підхопить. Закрий файл від інших користувачів сервера: `chmod 600 .env`.

**Збережи копію `.env` поза сервером** (менеджер паролів). Без неї бекапи відновлять
не все: секрети MFA в БД зашифровані `MFA_ENCRYPTION_KEY`, і з новим ключем жоден
користувач з MFA не зможе увійти. `SECRET_KEY` теж краще зберегти: новий ключ лише
розлогінить усіх, але це зайва незручність.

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
Пароль запитується двічі з клавіатури. Адмінка — `https://<домен>/admin`, але без MFA
персонал до неї не допускається. Поки немає фронтенду (а `/docs` на проді закритий),
MFA вмикається через `curl` прямо на сервері:
```
DOMAIN=<домен>; EMAIL=you@example.com
read -rs PASSWORD   # пароль не потрапить в історію shell
TOKEN=$(curl -s https://$DOMAIN/api/auth/login -H 'X-Client: native' \
  --data-urlencode "username=$EMAIL" --data-urlencode "password=$PASSWORD" \
  | python3 -c 'import sys, json; print(json.load(sys.stdin)["access_token"])')
curl -s -X POST https://$DOMAIN/api/auth/mfa/setup -H "Authorization: Bearer $TOKEN"
```
`secret` з відповіді додай у застосунок-автентифікатор вручну («ввести ключ»). Потім
підтверди кодом із застосунку:
```
curl -s https://$DOMAIN/api/auth/mfa/confirm -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' -d '{"code": "123456"}'
```
У відповіді — коди відновлення: збережи їх, вони показуються лише раз. Після цього
в адмінку входиш з email, паролем і кодом із застосунку.

## Оновлення
Автоматично: push у `main` → тести → CI запускає на сервері `update.sh`. Вручну те саме:
```
./update.sh
```
Скрипт робить бекап (БД і файли), `git pull`, збирає новий образ, застосовує міграції і лише потім
перезапускає застосунок. Якщо міграція впала, деплой зупиняється з помилкою, а стара версія
працює далі; помилку видно у виводі скрипта (у CI — у логах задачі `deploy`). Postgres
відкочує зміни схеми з невдалої міграції сам. Код на сервері не правиться: інакше
`git pull --ff-only` зупинить деплой. Під час перезапуску застосунку кілька секунд сайт
відповідає 502.

**Міграції мають бути сумісні з попередньою версією коду**, бо вона ще працює, поки
міграція виконується. Тобто спершу додаємо, потім прибираємо: нову обов'язкову колонку —
з default або спершу nullable; колонку чи таблицю видаляємо лише наступним деплоєм, коли
код її вже не використовує; перейменування — це нова колонка, перенесення даних і видалення
старої в наступних деплоях.

## Відкат
Нова версія зламана, але міграцій у ній не було: `git revert <коміт>` і push у `main`,
автодеплой поверне попередній код.

З міграцією — спершу відкати схему, потім код:
```
docker compose run --rm migrate alembic downgrade -1
```
(`-1` — на одну міграцію назад; повтори для кожної міграції з цього деплою), потім
`git revert` + push. Якщо `downgrade` неможливий або міграція зіпсувала дані — відновлення
з бекапу, який `update.sh` зробив перед деплоєм (найсвіжіший файл у `backups/`, див. нижче).
Дані, змінені після деплою, при цьому втрачаються.

## Автоматичний деплой
Налаштовується один раз.

1. **Сервер читає репозиторій.** Для приватного репозиторію на сервері:
   `ssh-keygen -t ed25519 -f ~/.ssh/github_repo -N ""`, публічну частину додай у GitHub:
   Settings → Deploy keys (без права запису). У `~/.ssh/config`:
   ```
   Host github.com
       IdentityFile ~/.ssh/github_repo
   ```
   Клонуй через `git@github.com:...`, гілка — `main`.
2. **CI заходить на сервер.** На своєму комп'ютері:
   `ssh-keygen -t ed25519 -f deploy_ci -N "" -C github-actions-deploy`.
   Публічну частину (`deploy_ci.pub`) допиши в `~/.ssh/authorized_keys` на сервері
   з обмеженням — цим ключем можна лише запустити оновлення:
   ```
   restrict,command="/home/<user>/app/deploy/update.sh" ssh-ed25519 AAAA... github-actions-deploy
   ```
3. **Секрети в GitHub:** Settings → Environments → створи `production`, у ньому секрети:
   - `DEPLOY_SSH_KEY` — вміст приватного `deploy_ci` (після цього файл з комп'ютера видали);
   - `DEPLOY_TARGET` — `<user>@<домен або IP>`;
   - `DEPLOY_KNOWN_HOSTS` — вивід `ssh-keyscan <домен або IP>`. Звір відбиток із тим,
     що на сервері показує `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub`:
     так CI не підключиться до підмінного сервера.

Поки `DEPLOY_TARGET` не задано (сервера ще немає), задача `deploy` пропускається.

## Бекапи
`./backup.sh` робить стиснений дамп БД і архів завантажених файлів (том `storage`: аватари
тощо) у `deploy/backups/` з однаковою датою в назві й видаляє копії, старші
за 14 днів (`KEEP_DAYS`). Щоденний запуск о 3:00 через `crontab -e`:
```
0 3 * * * /home/<user>/app/deploy/backup.sh >> /home/<user>/app/deploy/backups/backup.log 2>&1
```
Копії на тому ж сервері не рятують, якщо зникне сам сервер: регулярно забирай їх кудись
ще (інший сервер, об'єктне сховище, хоча б `scp` на свій комп'ютер).

Відновлення з копії (поточні дані замінюються). БД і файли відновлюй з копій з однаковою датою:
```
docker compose exec -T api sh -c 'rm -rf /app/storage/* && tar -xf - -C /app' < backups/<дата>-storage.tar
docker compose stop api
docker compose exec -T db pg_restore -U wood -d wood --clean --if-exists --no-owner < backups/<дата>.dump
docker compose start api
```
Файли відновлюються першими: для цього застосунок має працювати.
Відновлення варто колись перевірити заздалегідь: бекап, з якого не вийшло відновитися, — не бекап.

На новому сервері (старий зник): підготуй сервер і клонуй репозиторій як для першого
розгортання, але `.env` візьми зі збереженої копії — з тими самими `MFA_ENCRYPTION_KEY`
і `SECRET_KEY`. Потім підніми лише БД, відновлюй у порожню базу і запускай решту:
```
docker compose up -d --wait db
docker compose exec -T db pg_restore -U wood -d wood --no-owner < <файл>.dump
docker compose up -d --build
docker compose exec -T api tar -xf - -C /app < <дата>-storage.tar
```
`migrate` побачить, що схема вже актуальна, і нічого не змінить.

## Обслуговування
Прострочені refresh- і email-токени лишаються в БД, доки їх не прибрати. Час від часу
(наприклад, раз на місяць) запускай:
```
docker compose exec api wood cleanup
```
Команда видаляє лише прострочені токени, діючі сесії не чіпає.

## Діагностика
- Статус сервісів: `docker compose ps`
- Логи поточних контейнерів: `docker compose logs -f api`, а також `caddy`, `migrate`, `db`
- Логи з історією, зокрема попередніх версій до деплою, — у журналі сервера:
  ```
  journalctl CONTAINER_NAME=wood-prod-api-1 -f                # наживо
  journalctl CONTAINER_NAME=wood-prod-api-1 --since yesterday -o cat | grep WARNING
  ```
  `-o cat` друкує лише сам запис застосунку (JSON), без службових полів журналу.
- Сертифікат не отримується: домен не вказує на сервер або закриті 80/443 — дивись `docker compose logs caddy`
- Перезапуск застосунку: `docker compose restart api`

## Що лежить у томах
`pgdata` — дані БД, `caddy_data` — сертифікати. `docker compose down` їх не чіпає,
а `docker compose down -v` видаляє разом з усіма даними.
