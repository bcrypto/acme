import base64
import hashlib
import json
import os
import string
import sys

import requests

try:
    import bee2py
except ImportError:
    bee2py = None

class BignSigner:
    def __init__(self, level):
        self.level = level
        if bee2py is not None:
            self.privkey = bee2py.memAlloc(64)
            self.hash = bee2py.memAlloc(64)
            self.der = bee2py.memAlloc(64)
            self.sig = bee2py.memAlloc(64+32)
            count = bee2py.new_sizeTarr(1)
            bee2py.sizeTarr_setitem(count, 0, 64)
            self.params = bee2py.bign_params()
            if self.level == 128:
                bee2py.bignParamsStd(self.params, "1.2.112.0.2.0.34.101.45.3.1")
                bee2py.bignOidToDER(bee2py.vp2op(self.der), count, 
                    "1.2.112.0.2.0.34.101.31.81")
            elif self.level == 192:
                bee2py.bignParamsStd(self.params, "1.2.112.0.2.0.34.101.45.3.2")
                bee2py.bignOidToDER(bee2py.vp2op(self.der), count, 
                    "1.2.112.0.2.0.34.101.77.12")
            elif self.level == 256:
                bee2py.bignParamsStd(self.params, "1.2.112.0.2.0.34.101.45.3.3")
                bee2py.bignOidToDER(bee2py.vp2op(self.der), count, 
                    "1.2.112.0.2.0.34.101.77.13")
            else:
                raise ValueError("Incorrect Bign level")
            self.count = bee2py.sizeTarr_getitem(count, 0)
            bee2py.delete_sizeTarr(count)
        self.public_key = None

    def setkey(self, key: bytes):
        if len(key) * 4 != self.level:
            raise ValueError("Incorrect key size")
        if bee2py is not None:
            bee2py.hexTo(self.privkey, key.hex()) 
            print(f"Private key: {key.hex()}")
            code = b64url_encode(key)
            print(f"Private key (b64): {code}")
            pubkey = bee2py.memAlloc(128)
            sbuf = "0"*1000
            bee2py.bignPubkeyCalc(bee2py.vp2op(pubkey), self.params, 
                bee2py.vp2op(self.privkey))
            sbuf = bee2py.hexFrom(sbuf, pubkey, self.level // 2)
            print(f"Public key: {sbuf}")
            pk = bytes.fromhex(sbuf)
            code = b64url_encode(pk)
            self.public_key = code
            print(f"Public key (b64): {code}")

    def thumbprint(self) -> str:
        # RFC 7638: SHA-256 of the canonical public JWK. The ACME server
        # compares the HTTP-01 body with token + '.' + this value.
        if not self.public_key:
            raise ValueError("Public key is not set")
        curve = {128: "BIGNS128", 192: "BIGNS192", 256: "BIGNS256"}[self.level]
        jwk = {"crv": curve, "kty": "OKP", "x": self.public_key}
        canonical = json.dumps(jwk, separators=(",", ":"), sort_keys=True)
        return b64url_encode(hashlib.sha256(canonical.encode("utf-8")).digest())

    def sign(self, value: bytes):
        if bee2py is not None:
            n = len(value)
            v = bee2py.memAlloc(n)
            bee2py.hexTo(v, value.hex()) 
            if self.level == 128:
                bee2py.beltHash(bee2py.vp2op(self.hash), v, n)
            elif self.level == 192:
                bee2py.bashHash(bee2py.vp2op(self.hash), 192, v, n)
            elif self.level == 256:
                bee2py.bashHash(bee2py.vp2op(self.hash), 256, v, n)
            err = bee2py.bignSign2(
                bee2py.vp2op(self.sig), 
                self.params, 
                bee2py.vp2op(self.der), 
                self.count, 
                bee2py.vp2op(self.hash), 
                bee2py.vp2op(self.privkey), 
                None, 0)
            bee2py.memFree(v)
            v = None
            if err != 0:
                print(err)
            sbuf = "0"*200
            sbuf = bee2py.hexFrom(sbuf, self.sig, self.level * 3 // 8)
            return bytes.fromhex(sbuf)
        else:
            return value

    def __del__(self):
        if bee2py is not None:
            bee2py.memFree(self.privkey)
            bee2py.memFree(self.hash)
            bee2py.memFree(self.der)
            bee2py.memFree(self.sig)
        
def load_config(path):
    with open(path, "r") as f:
        return json.load(f)

def _lookup(data, field, ignore_case):
    if not isinstance(data, dict):
        return None
    if field in data:
        return data[field]
    if not ignore_case:
        return None
    folded = field.casefold()
    for key, value in data.items():
        if str(key).casefold() == folded:
            return value
    return None

def load_previous(file, jsonpath):
    try:
        with open(file, "r") as f:
            data = json.load(f)
        # простая навигация вида "body.user_id"
        # имена в headers сравниваются без учёта регистра: Replay-Nonce и replay-nonce
        parts = jsonpath.split(".")
        ignore_case = False
        for p in parts:
            # если есть индекс в квадратных скобках
            if "[" in p and "]" in p:
                # например "items[0]"
                field, idx_str = p.split("[", 1)
                idx = int(idx_str[:-1])  # убрать "]"
                data = _lookup(data, field, ignore_case)
                if isinstance(data, list):
                    data = data[idx]
                else:
                    raise ValueError(f"Field {field} is not a list")
            else:
                field = p
                data = _lookup(data, field, ignore_case)
            if field.casefold() == "headers":
                ignore_case = True
        return data
    except OSError as e:
        print(f"Failed to load {jsonpath} from {file}: {e}")
        return None
    except ValueError as e:
        print(f"Incorrect format of file {file}: {e}")
        return None

def replace_placeholders(text:str, config, outdir) -> str:
    # Parse the string and filter out the field names
    formatter = string.Formatter()
    placeholders = [name for _, name, _, _ in formatter.parse(text) 
                    if name is not None]
    replacement = {}
    for p in placeholders:
        prev_file = os.path.join(outdir, config[p]["file"])
        value = load_previous(prev_file, config[p]["jsonpath"])
        if value is not None:
            replacement[p] = value
    return text.format(**replacement)

def b64url_decode(data: str) -> bytes:
    """Декодирование base64url без паддинга."""
    # восстановить паддинг
    padding = 4 - (len(data) % 4)
    if padding != 4:
        data += "=" * padding
    return base64.urlsafe_b64decode(data)

def b64url_encode(data: bytes) -> str:
    """Base64url без паддинга."""
    return base64.urlsafe_b64encode(data).rstrip(b'=').decode('ascii')

def dump_str(s:str)->str:
    return b64url_encode(s.encode('utf-8'))

def dump_dict(data:dict)->str:
    return dump_str(json.dumps(data, ensure_ascii=False))

def jws_encode(entry:dict, outdir:str, signer:BignSigner)->dict:
    jws_header = entry.get('jws_header', {})
    header = {name: replace_placeholders(value, entry, outdir) 
            if type(value) is str else value
        for name, value in jws_header.items() }
    protected = dump_dict(header)
    # payload = dump_dict(entry["payload"])
    raw_payload = entry.get("payload")
    if raw_payload == "":
        payload = ""
    elif isinstance(raw_payload, str):
        payload = dump_str(raw_payload)
    else:
        payload = dump_dict(raw_payload)    
    body = protected + '.' + payload
    binary = body.encode('utf-8')
    sig = signer.sign(binary)
    signature = b64url_encode(sig)
    return {
        'protected': protected,
        'payload': payload,
        'signature': signature
    }

def imito(body:bytes, key:bytes)->bytes:
    if bee2py is not None:
        keylen = len(key)
        imitokey = bee2py.memAlloc(keylen)
        bee2py.hexTo(imitokey, key.hex()) 
        mac = bee2py.memAlloc(32)
        n = len(body)
        v = bee2py.memAlloc(n)
        bee2py.hexTo(v, body.hex()) 
        err = bee2py.beltHMAC(bee2py.vp2op(mac), v, n, bee2py.vp2op(imitokey), 
            keylen)
        if err != 0:
            print(err)
        sbuf = "0"*100
        sbuf = bee2py.hexFrom(sbuf, mac, 32)
        bee2py.memFree(imitokey)
        bee2py.memFree(v)
        bee2py.memFree(mac)
        return bytes.fromhex(sbuf)
    else:
        return body

def sign_external(entry:dict, outdir:str)->dict:
    ext = entry.get('payload', {}).get('externalAccountBinding', {})
    jws_header = ext.get('protected', {})
    header = {name: replace_placeholders(value, entry, outdir) 
            if type(value) is str else value
        for name, value in jws_header.items() }
    protected = dump_dict(header)
    payload = dump_dict(ext["payload"])
    body = protected + '.' + payload
    binary = body.encode('utf-8')
    key = ext.get("key", "")
    binkey = b64url_decode(key)
    sig = imito(binary, binkey)
    signature = b64url_encode(sig)
    return {
        'protected': protected,
        'payload': payload,
        'signature': signature
    }

def is_json(resp):
    return resp.headers.get("Content-Type","").startswith("application/json")

def run_tests(config, outdir, signer):
    os.makedirs(outdir, exist_ok=True)

    head = {
        "User-Agent": "AcmeTestClient/1.0"
    }

    for entry in config:
        endpoint = entry.get("endpoint")
        method = entry.get("method", "GET").upper()
        payload = entry.get("payload")
        outfile = entry.get(
            "outfile", 
            endpoint.strip("/").replace("/", "_") + ".json"
        )

        # если нужно подставить данные из прошлых ответов
        if "{" in endpoint:
            endpoint = replace_placeholders(endpoint, entry, outdir)

        url = endpoint
        print(f"Requesting {method} {url}")

        try:
            if method == "GET":
                resp = requests.get(url, headers=head, verify=False)
            elif method == "POST":
                ext = "externalAccountBinding"
                if isinstance(payload, dict) and ext in payload:
                    payload[ext] = sign_external(entry, outdir)
                if "jws_header" in entry:
                    head["Content-Type"] = "application/jose+json"
                    payload = jws_encode(entry, outdir, signer)

                resp = requests.post(url, headers=head, json=payload, 
                    verify=False)
            else:
                print(f"Unsupported method: {method}")
                continue

            data = {
                "status_code": resp.status_code,
                "headers": dict(resp.headers),
                "body": resp.json() if is_json(resp) and resp.status_code != 204 else resp.text
            }

            outpath = os.path.join(outdir, outfile)
            with open(outpath, "w") as f:
                json.dump(data, f, indent=2)

            print(f"Saved response to {outpath}")

            
            if "token_path" in entry:
                token_path = entry["token_path"]
                body = data.get("body")
                challenges = body.get("challenges")
                for challenge in challenges:
                    if challenge.get("type") == "http-01":
                        token = challenge.get("token")
                        outpath = token_path.replace("TOKEN", token)
                        key_authorization = f"{token}.{signer.thumbprint()}"
                        with open(outpath, "w") as f:
                            f.write(key_authorization)
                        print(f"Saved key authorization to {outpath}")

        except requests.exceptions.RequestException as e:
            print(f"Error requesting {url}: {e}")

if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("Usage: python client.py <config.json>")
        sys.exit(1)

    config_path = sys.argv[1]

    config = load_config(config_path)
    endpoints = config.get("requests", [])
    outdir = config.get("save_answers_dir")
    pk = b64url_decode(config.get("private_key"))
    signer = BignSigner(len(pk) * 4)
    signer.setkey(pk)
    run_tests(endpoints, outdir, signer)
