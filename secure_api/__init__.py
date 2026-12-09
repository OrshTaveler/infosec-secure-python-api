"""Учебное API: Flask, SQLite, JWT и scrypt."""
import os
import sqlite3
from datetime import datetime, timedelta, timezone
from functools import wraps
from pathlib import Path

import click
import jwt
from flask import Flask, current_app, g, jsonify, request
from markupsafe import escape
from werkzeug.exceptions import HTTPException
from werkzeug.security import check_password_hash, generate_password_hash


def db():
    if 'db' not in g:
        g.db = sqlite3.connect(current_app.config['DATABASE'])
        g.db.row_factory = sqlite3.Row
        g.db.execute('PRAGMA foreign_keys = ON')
    return g.db


def protected(view):
    @wraps(view)
    def wrapper(*args, **kwargs):
        scheme, _, token = request.headers.get('Authorization', '').partition(' ')
        if scheme.lower() != 'bearer' or not token or len(token) > 4096:
            return jsonify(error='Authentication required'), 401
        try:
            claims = jwt.decode(
                token, current_app.config['JWT_SECRET'], algorithms=['HS256'],
                issuer='secure-api', audience='secure-api-client',
                options={'require': ['sub', 'iat', 'exp', 'iss', 'aud']},
            )
            user = db().execute('SELECT id, username FROM users WHERE id = ?',
                                (claims['sub'],)).fetchone()
            if user is None:
                raise jwt.InvalidTokenError('Unknown user')
        except jwt.InvalidTokenError:
            return jsonify(error='Invalid or expired token'), 401
        g.user = user
        return view(*args, **kwargs)
    return wrapper


def note_json(row):
    return {'id': row['id'], 'title': str(escape(row['title'])),
            'content': str(escape(row['content']))}


def create_app(config=None):
    app = Flask(__name__, instance_relative_config=True)
    app.config.from_mapping(
        JWT_SECRET=os.environ.get('JWT_SECRET'),
        DATABASE=os.environ.get('DATABASE', str(Path(app.instance_path) / 'api.sqlite3')),
        MAX_CONTENT_LENGTH=16 * 1024,
    )
    if config:
        app.config.update(config)
    secret = app.config['JWT_SECRET']
    if not isinstance(secret, str) or len(secret.encode()) < 32:
        raise RuntimeError('Set JWT_SECRET to a random secret of at least 32 bytes')
    Path(app.config['DATABASE']).parent.mkdir(parents=True, exist_ok=True)

    @app.teardown_appcontext
    def close_db(_error):
        connection = g.pop('db', None)
        if connection is not None:
            connection.close()

    @app.after_request
    def security_headers(response):
        response.headers['X-Content-Type-Options'] = 'nosniff'
        response.headers['Content-Security-Policy'] = "default-src 'none'; frame-ancestors 'none'"
        response.headers['Cache-Control'] = 'no-store'
        return response

    @app.errorhandler(HTTPException)
    def http_error(error):
        return jsonify(error=error.name), error.code

    @app.cli.command('init-db')
    def init_db():
        db().executescript('''
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY,
                username TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS notes (
                id INTEGER PRIMARY KEY,
                user_id INTEGER NOT NULL REFERENCES users(id),
                title TEXT NOT NULL,
                content TEXT NOT NULL
            );
        ''')
        db().commit()
        click.echo('Database initialized')

    @app.cli.command('create-user')
    @click.argument('username')
    @click.password_option()
    def create_user(username, password):
        if not 1 <= len(username) <= 64 or not 12 <= len(password) <= 256:
            raise click.ClickException('Username: 1–64 chars; password: 12–256 chars')
        try:
            db().execute('INSERT INTO users (username, password_hash) VALUES (?, ?)',
                         (username, generate_password_hash(password, method='scrypt')))
            db().commit()
        except sqlite3.IntegrityError as exc:
            raise click.ClickException('User already exists') from exc
        click.echo('User created')

    # A dummy hash makes unknown users follow the password verification path too.
    dummy_hash = generate_password_hash(os.urandom(32).hex(), method='scrypt')

    @app.post('/auth/login')
    def login():
        body = request.get_json(silent=True)
        if not isinstance(body, dict):
            return jsonify(error='JSON object required'), 400
        username, password = body.get('login'), body.get('password')
        if (not isinstance(username, str) or not 1 <= len(username) <= 64
                or not isinstance(password, str) or not 1 <= len(password) <= 256):
            return jsonify(error='Invalid login or password format'), 400
        user = db().execute('SELECT * FROM users WHERE username = ?', (username,)).fetchone()
        valid = check_password_hash(user['password_hash'] if user else dummy_hash, password)
        if user is None or not valid:
            return jsonify(error='Invalid credentials'), 401
        now = datetime.now(timezone.utc)
        token = jwt.encode({'sub': str(user['id']), 'iat': now,
                            'exp': now + timedelta(minutes=15), 'iss': 'secure-api',
                            'aud': 'secure-api-client'}, app.config['JWT_SECRET'], algorithm='HS256')
        # B106: Bearer is an OAuth scheme name, not a hardcoded password.
        return jsonify(access_token=token, token_type='Bearer', expires_in=900)  # nosec B106

    @app.get('/api/data')
    @protected
    def data():
        rows = db().execute('SELECT id, title, content FROM notes WHERE user_id = ? ORDER BY id',
                            (g.user['id'],)).fetchall()
        return jsonify(data=[note_json(row) for row in rows])

    @app.post('/api/notes')
    @protected
    def create_note():
        body = request.get_json(silent=True)
        if not isinstance(body, dict):
            return jsonify(error='JSON object required'), 400
        title, content = body.get('title'), body.get('content')
        if (not isinstance(title, str) or not 1 <= len(title.strip()) <= 120
                or not isinstance(content, str) or len(content) > 4000):
            return jsonify(error='Title: 1–120 chars; content: at most 4000 chars'), 400
        cursor = db().execute('INSERT INTO notes (user_id, title, content) VALUES (?, ?, ?)',
                              (g.user['id'], title, content))
        db().commit()
        return jsonify(note_json({'id': cursor.lastrowid, 'title': title, 'content': content})), 201

    return app
