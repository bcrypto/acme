FROM docker.io/python:3.15.2-alpine3.24 AS build

# bee2evp commit that provides the STB 34.101.45 engine (belt, bash, bign).
ARG BEE2EVP_REF=4768a5cf34c5486716c79a3bd0c6d21375a446e3
# Tags the patches in patch/ were produced against.
ARG CRYPTOGRAPHY_REF=50.0.2
ARG JWCRYPTO_REF=v1.6.2

ARG OPENSSL_REF=openssl-3.5.6

RUN apk add --no-cache \
        bash \
        build-base \
        cargo \
        cmake \
        git \
        linux-headers \
        perl \
        pkgconf \
        rust \
        sed

RUN pip install maturin cffi typing-extensions

# bee2evp/scripts/build.sh downloads OpenSSL, patches it with bpatch, and
# installs OpenSSL, bee2 and the bee2evp engine into /opt/openssl.
ENV BEE2EVP_INSTALL_DIR=/opt/openssl
RUN set -eu; \
    git clone --filter=blob:none --no-checkout https://github.com/bcrypto/bee2evp.git /tmp/bee2evp; \
    git -C /tmp/bee2evp fetch --depth 1 origin "$BEE2EVP_REF"; \
    git -C /tmp/bee2evp checkout --detach FETCH_HEAD; \
    cd /tmp/bee2evp; \
    bash scripts/build.sh -s -b "$OPENSSL_REF"; \
    test -x /opt/openssl/bin/openssl; \
    test -f /opt/openssl/lib/libbee2evp.so; \
    rm -rf /tmp/bee2evp

RUN git clone --depth 1 --branch "$CRYPTOGRAPHY_REF" https://github.com/pyca/cryptography.git /tmp/cryptography \
    && git clone --depth 1 --branch "$JWCRYPTO_REF" https://github.com/latchset/jwcrypto.git /tmp/jwcrypto

COPY patch/cryptography /tmp/patch/cryptography
COPY patch/jwcrypto /tmp/patch/jwcrypto

# Link cryptography to the OpenSSL built by bee2evp, engine included.
RUN set -eu; \
    cp /tmp/patch/cryptography/provided.py /tmp/cryptography/src/cryptography/hazmat/primitives/asymmetric/provided.py; \
    git -C /tmp/cryptography apply /tmp/patch/cryptography/cryptography.patch; \
    git -C /tmp/jwcrypto apply /tmp/patch/jwcrypto/jwcrypto.patch; \
    PKG_CONFIG_PATH=/opt/openssl/lib/pkgconfig \
    OPENSSL_DIR=/opt/openssl \
    OPENSSL_NO_VENDOR=1 \
    LD_LIBRARY_PATH=/opt/openssl/lib \
        pip install --no-cache-dir /tmp/cryptography; \
    pip install --no-cache-dir /tmp/jwcrypto; \
    rm -rf /tmp/cryptography /tmp/jwcrypto /tmp/patch

FROM docker.io/python:3.15.2-alpine3.24

COPY --from=build /opt/openssl /opt/openssl
COPY --from=build /usr/local/lib/python3.15 /usr/local/lib/python3.15
COPY --from=build /usr/local/bin/ /usr/local/bin/

ENV PATH=/opt/openssl/bin:$PATH \
    LD_LIBRARY_PATH=/opt/openssl/lib \
    OPENSSL_CONF=/opt/openssl/openssl.cnf \
    SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt

RUN <<'SH'
set -eu
arch="$(uname -m)"
echo "/opt/openssl/lib:/lib:/usr/local/lib:/usr/lib" > "/etc/ld-musl-${arch}.path"
openssl engine -t -c bee2evp
so="$(python -c 'import cryptography.hazmat.bindings as bindings, pathlib; print(next(pathlib.Path(bindings.__file__).parent.glob("_rust*.so")))')"
# ldd loads the extension outside Python. Preload libpython so its symbols resolve.
libpython="$(python -c 'import pathlib, sysconfig; print(pathlib.Path(sysconfig.get_config_var("LIBDIR")) / sysconfig.get_config_var("LDLIBRARY"))')"
LD_PRELOAD="$libpython" ldd "$so" | grep '/opt/openssl/lib/libcrypto'
python - <<'PY'
import jwcrypto.jws
from cryptography.hazmat.bindings.openssl.binding import Binding
from cryptography.hazmat.primitives.asymmetric.provided import ProviderPrivateKey

assert "BIGNS128" in jwcrypto.jws.default_allowed_algs
assert ProviderPrivateKey is not None
nid = Binding().lib.OBJ_txt2nid(b"bign-curve256v1")
if nid == 0:
    raise SystemExit("bee2evp is not visible to cryptography")
PY
SH
