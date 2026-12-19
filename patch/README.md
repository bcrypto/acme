# Patches for Python libraries

Activate custom Python virtual environment before patched library installation:
```
python3 -m venv env
. env/bin/activate
```
Prerequisites:
```
sudo apt install python3-dev
echo "BEE2EVP_PATH=../path/to/bee2evp" > .env
```

## Cryptography
Patch for git diff and a file to copy are in the folder `cryptography`.
OpenSSL installation with options `no-shared no-ssl2 no-ssl3 -fPIC` should
be used for build.

Run build script with options for setup+patch `-s` and build+install '-b':
```
bash scripts/build.sh -s -b
```

## Others
Run build script with options for libraries `-l` and program patchs '-p':
```
bash scripts/build.sh -l -p
```

## Certbot
Install
```
. env/bin/activate
pip install build/josepy
pip install build/certbot/acme
pip install build/certbot/certbot
```
Register user
```
bash scripts/certbot.sh register --email admin@example.com --agree-tos --server http://127.0.0.1:8430/dir --key-type bign --elliptic-curve bign-curve256v1
```
Clean users folder
```
rm -rf ~/.config/letsencrypt/accounts
```
Start certificate process
```
bash scripts/certbot.sh certonly --email admin@example.com --agree-tos --server http://127.0.0.1:8430/dir --manual --preferred-challenges http -d example.com --key-type bign --elliptic-curve bign-curve256v1
```

## Acme-ca-server
```
docker compose -f compose.dev.yml build app
docker compose -f compose.dev.yml up app db
```