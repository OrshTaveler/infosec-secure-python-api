# Защищенный API заметок

Python 3.13+, Flask, SQLite, JWT (HS256, 15 минут), scrypt. Три метода:

| Метод | Путь | Назначение |
|---|---|---|
| POST | /auth/login | JSON с полями login/password; возвращает JWT |
| GET | /api/data | Заметки текущего пользователя, требуется Bearer JWT |
| POST | /api/notes | Создание заметки (title/content), требуется Bearer JWT |

## Запуск (macOS/Linux)

```sh
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements-dev.txt
export JWT_SECRET="$(python -c 'import secrets; print(secrets.token_hex(32))')"
flask --app secure_api init-db
flask --app secure_api create-user alice
flask --app secure_api run --host 127.0.0.1 --port 5000
```

Пароль задается интерактивно: 12–256 символов. Секрет сохраните в менеджере секретов для повторных запусков; смена секрета аннулирует ранее выданные JWT. Не включайте debug. Встроенный сервер предназначен для локальной учебной демонстрации. Для публикации нужны HTTPS, WSGI-сервер и ограничение частоты попыток входа на reverse proxy. Долгоживущие сессии, logout/revocation и распределенный rate limiting в эту работу не входят.

## curl

В другом терминале:

```sh
curl -i http://127.0.0.1:5000/api/data
# 401
read -s API_PASSWORD
export API_PASSWORD
TOKEN=$(python -c 'import os,json; print(json.dumps({"login":"alice","password":os.environ["API_PASSWORD"]}))' | curl -fsS http://127.0.0.1:5000/auth/login -H 'Content-Type: application/json' --data-binary @- | python -c 'import sys,json; print(json.load(sys.stdin)["access_token"])')
unset API_PASSWORD
curl -i http://127.0.0.1:5000/api/notes -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' -d '{"title":"Первая заметка","content":"Проверка API"}'
# 201
curl -i http://127.0.0.1:5000/api/data -H "Authorization: Bearer $TOKEN"
# 200
```

SQL содержит только placeholders `?`; возвращаемые пользовательские строки экранируются через MarkupSafe. JSON имеет `Content-Type: application/json`, `nosniff` и `no-store`. На клиенте следует выводить данные через textContent, не innerHTML. Пароли и JWT в логи не записываются.

## Проверки

```sh
mkdir -p reports
python -m pytest -q --junitxml=reports/pytest.xml
bandit -r secure_api -f json -o reports/bandit.json
pip-audit -r requirements.txt -f json -o reports/pip-audit.json
# Установить Snyk CLI и авторизоваться через snyk auth:
snyk test --file=requirements.txt --package-manager=pip --command=python3 --severity-threshold=high --json-file-output=reports/snyk.json
```

В Bandit единственное точечное исключение B106 относится к `token_type='Bearer'`: это название схемы, не пароль. Другие проверки не отключены.

## GitHub Actions

Workflow запускается на push, pull_request и вручную. Jobs: pytest + Bandit, pip-audit и Snyk SCA. Отчеты доступны в Artifacts даже при ошибке сканера. Snyk блокирует high/critical; pip-audit — любую найденную известную уязвимость. Для Snyk добавьте токен учетной записи в repository secret `SNYK_TOKEN` (Settings → Secrets and variables → Actions). Не сохраняйте токен в файлах и не присылайте его в чат. Без секрета Snyk job завершится ошибкой, а не будет выдавать пропуск за успешную проверку. Для PR из fork секреты недоступны; не заменяйте событие на pull_request_target с выполнением непроверенного кода.

Автоматическое развертывание не настроено: задание требует проверки при push/PR, целевой сервер не задан.

Документация: [Flask security](https://flask.palletsprojects.com/en/stable/web-security/), [Snyk test](https://docs.snyk.io/developer-tools/snyk-cli/commands/test).
