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
Setup:
1. Copy `opra` folder from BPKI output to `acme_ca_server/import/opra` and
create file `pass` with password inside target folder.
2. Copy `ca1` certificate and chain from BPKI output to 
`acme_ca_server/import/ca1`.

Run:
```
docker compose -f compose.dev.yml build app
docker compose -f compose.dev.yml up app db
```

## Testing for acme.test
Certbot standalone on this machine fails before the challenge because it cannot bind TCP port 80 without root. The ACME server also always checks `http://<domain>:80/.well-known/acme-challenge/<token>`, so `--http-01-port` alone is not enough.

The server is up at `http://127.0.0.1:8080/acme/directory`. Docker Desktop can publish host port 80 without running certbot as root, and the CA container can reach the host as `host.docker.internal`.

**1. Use a local test domain.**  
Use a name with a dot, such as `acme.test`. `localhost` is rejected by the server domain check.

Add this to the `app` service in `build/acme_ca_server/compose.dev.yml`, then recreate the app container:

```yaml
extra_hosts:
  - "acme.test:host-gateway"
```

On Docker Desktop, `host-gateway` is the host. Confirm from the container:

```bash
docker exec acme_ca_server-app-1 getent hosts acme.test
```

**2. Let certbot listen on an unprivileged port, and put port 80 in front of it.**  
Activate the virtualenv first. `scripts/certbot.sh` calls `certbot` from `PATH`.

```bash
. env/bin/activate
bash scripts/certbot.sh certonly \
  --email admin@example.com --agree-tos \
  --server http://127.0.0.1:8080/acme/directory \
  --standalone --preferred-challenges http \
  --http-01-port 5002 --http-01-address 0.0.0.0 \
  -d acme.test \
  --key-type bign --elliptic-curve bign-curve256v1
```

While that is waiting, forward port 80 to certbot:

```bash
docker run --rm --name acme-http01 -p 80:80 btls/bee2evp-py \
  sh -c 'apk add --no-cache socat >/dev/null && socat TCP-LISTEN:80,fork,reuseaddr TCP:host.docker.internal:5002'
```

The CA container then fetches `http://acme.test:80/...`, Docker delivers that to the host, and `socat` passes it to certbot on port 5002.

**3.Use own csr**
The CSR that Certbot generates itself has an empty subject and puts the names only in SAN. The built-in way to add country is --csr: create the CSR yourself, then give that file to certonly.

--csr works only with certonly. The CSR must contain a SAN for every requested name. Certbot will not renew that certificate automatically.
```
source ../bee2evp/scripts/env.sh
openssl genpkey -algorithm bign -pkeyopt params:bign-curve256v1 -out acme.test.key
openssl req -new -key acme.test.key \
  -subj "/C=BY/CN=acme.test" \
  -addext "subjectAltName=DNS:acme.test" \
  -out acme.test.csr

bash scripts/certbot.sh certonly \
  --csr acme.test.csr \
  --email admin@example.com --agree-tos \
  --server http://127.0.0.1:8080/acme/directory \
  --standalone --preferred-challenges http \
  --http-01-port 5002 --http-01-address 0.0.0.0
  --key-type bign --elliptic-curve bign-curve256v1
```
