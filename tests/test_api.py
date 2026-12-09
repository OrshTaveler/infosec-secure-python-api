from datetime import datetime, timedelta, timezone
import secrets
import sqlite3

import jwt
import pytest
from werkzeug.security import check_password_hash
from secure_api import create_app


@pytest.fixture()
def app(tmp_path):
    application = create_app({'TESTING': True, 'JWT_SECRET': secrets.token_hex(32),
                              'DATABASE': str(tmp_path / 'test.sqlite3')})
    runner = application.test_cli_runner()
    assert runner.invoke(args=['init-db']).exit_code == 0
    for name in ['alice', 'bob']:
        assert runner.invoke(args=['create-user', name], input='LongPassword123!\nLongPassword123!\n').exit_code == 0
    return application


@pytest.fixture()
def client(app):
    return app.test_client()


def auth(client, login='alice'):
    result = client.post('/auth/login', json={'login': login, 'password': 'LongPassword123!'})
    assert result.status_code == 200
    return {'Authorization': 'Bearer ' + result.json['access_token']}


@pytest.mark.parametrize('method,path', [('get', '/api/data'), ('post', '/api/notes')])
def test_unauthorized(client, method, path):
    assert getattr(client, method)(path).status_code == 401


@pytest.mark.parametrize('login,password', [('alice', 'wrong'), ('missing', 'wrong'), ("' OR 1=1 --", 'wrong')])
def test_bad_credentials(client, login, password):
    assert client.post('/auth/login', json={'login': login, 'password': password}).status_code == 401


def test_notes_xss_sqli_and_isolation(client):
    headers = auth(client)
    payload = {'title': '<script>alert(1)</script>', 'content': "'); DROP TABLE users; --"}
    response = client.post('/api/notes', headers=headers, json=payload)
    assert response.status_code == 201
    assert response.json['title'] == '&lt;script&gt;alert(1)&lt;/script&gt;'
    result = client.get('/api/data', headers=headers)
    assert result.json['data'] == [response.json]
    assert result.headers['X-Content-Type-Options'] == 'nosniff'
    assert result.mimetype == 'application/json'
    assert client.get('/api/data', headers=auth(client, 'bob')).json == {'data': []}
    auth(client)  # users table survived the SQL payload.


@pytest.mark.parametrize('kind', ['expired', 'forged', 'missing-exp', 'wrong-audience', 'unknown-user', 'none'])
def test_bad_tokens(client, app, kind):
    now = datetime.now(timezone.utc)
    claims = {'sub': '1', 'iat': now, 'exp': now + timedelta(minutes=15),
              'iss': 'secure-api', 'aud': 'secure-api-client'}
    if kind == 'expired':
        claims['exp'] = now - timedelta(seconds=1)
    if kind == 'missing-exp':
        del claims['exp']
    if kind == 'wrong-audience':
        claims['aud'] = 'other'
    if kind == 'unknown-user':
        claims['sub'] = '999'
    key = secrets.token_hex(32) if kind == 'forged' else app.config['JWT_SECRET']
    token = jwt.encode(claims, '' if kind == 'none' else key, algorithm='none' if kind == 'none' else 'HS256')
    assert client.get('/api/data', headers={'Authorization': 'Bearer ' + token}).status_code == 401


@pytest.mark.parametrize('body', [[], None, {'login': 1, 'password': []}, {'login': 'alice', 'password': 'x' * 257}])
def test_bad_login_format(client, body):
    assert client.post('/auth/login', json=body).status_code == 400


@pytest.mark.parametrize('body', [[], {}, {'title': '', 'content': ''}, {'title': 'ok', 'content': 'x' * 4001}])
def test_bad_note_format(client, body):
    assert client.post('/api/notes', json=body, headers=auth(client)).status_code == 400


def test_size_limit(client):
    assert client.post('/auth/login', data='x' * 17000, content_type='application/json').status_code == 413


def test_password_storage(app):
    with sqlite3.connect(app.config['DATABASE']) as connection:
        stored = connection.execute('SELECT password_hash FROM users LIMIT 1').fetchone()[0]
    assert stored.startswith('scrypt:')
    assert stored != 'LongPassword123!'
    assert check_password_hash(stored, 'LongPassword123!')


def test_secret_required():
    with pytest.raises(RuntimeError):
        create_app({'JWT_SECRET': 'short'})
