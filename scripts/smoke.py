"""Real HTTP smoke test through curl; uses a temporary database and random secrets."""
import json
from pathlib import Path
import secrets
import subprocess
import tempfile
import threading

from werkzeug.serving import make_server
from secure_api import create_app


def main():
    with tempfile.TemporaryDirectory() as folder:
        password = secrets.token_urlsafe(24)
        app = create_app({'JWT_SECRET': secrets.token_hex(32),
                          'DATABASE': str(Path(folder) / 'smoke.sqlite3')})
        runner = app.test_cli_runner()
        assert runner.invoke(args=['init-db']).exit_code == 0
        assert runner.invoke(args=['create-user', 'alice'],
                             input=f'{password}\n{password}\n').exit_code == 0
        server = make_server('127.0.0.1', 0, app)
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        results = []

        def call(method, route, payload=None, token=None):
            args = ['curl', '--silent', '--show-error', '--max-time', '10',
                    '-X', method, f'http://127.0.0.1:{server.server_port}{route}', '-w', '\n%{http_code}']
            if token:
                args += ['-H', f'Authorization: Bearer {token}']
            if payload is not None:
                args += ['-H', 'Content-Type: application/json', '--data-binary', '@-']
            raw = subprocess.run(args, input=json.dumps(payload) if payload is not None else '',
                                 capture_output=True, text=True, check=True).stdout
            body, status = raw.rsplit('\n', 1)
            result = json.loads(body)
            public = dict(result)
            if 'access_token' in public:
                public['access_token'] = '[JWT REDACTED]'
            results.append({'method': method, 'path': route, 'status': int(status), 'body': public})
            return int(status), result

        try:
            assert call('GET', '/api/data')[0] == 401
            assert call('POST', '/auth/login', {'login': 'alice', 'password': 'wrong'})[0] == 401
            status, body = call('POST', '/auth/login', {'login': 'alice', 'password': password})
            assert status == 200
            token = body['access_token']
            assert call('POST', '/api/notes', {'title': '<script>alert(1)</script>', 'content': 'Demo'}, token)[0] == 201
            assert call('GET', '/api/data', token=token)[0] == 200
            assert call('GET', '/api/data', token='invalid')[0] == 401
            Path('reports').mkdir(exist_ok=True)
            Path('reports/curl.json').write_text(json.dumps(results, ensure_ascii=False, indent=2))
            print('curl: 6 HTTP checks passed; reports/curl.json (JWT redacted)')
        finally:
            server.shutdown()
            worker.join(timeout=5)
            server.server_close()


if __name__ == '__main__':
    main()
