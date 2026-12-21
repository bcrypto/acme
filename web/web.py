import re
from pathlib import Path

from flask import Flask, abort, send_from_directory

app = Flask(__name__)

# ACME HTTP-01 tokens are stored as files named by the challenge token.
CHALLENGE_DIR = Path(__file__).resolve().parent / '.well-known' / 'acme-challenge'
TOKEN_RE = re.compile(r'^[A-Za-z0-9_-]+$')


@app.get('/.well-known/acme-challenge/<token>')
def acme_challenge(token: str):
    if not TOKEN_RE.fullmatch(token):
        abort(404)
    path = CHALLENGE_DIR / token
    if not path.is_file():
        abort(404)
    return send_from_directory(CHALLENGE_DIR, token, mimetype='text/plain')


if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5002)
