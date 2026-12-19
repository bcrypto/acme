# Test client ACME

Requirements:
```bash
pip install requests
git clone --recurse-submodules https://github.com/bcrypto/bee2ports.git
cd bee2ports/bee2
mkdir build
cd build
cmake ..
make 
make install
cd ../..
swig -python -cpperraswarn -o bee2py/bee2_wrap.c -outdir bee2py bee2.i 
python3 -m pip install .
```

Start:
```bash
python3 client.py config/config.json
```

Search and deactivation of account:
```bash
python3 client.py config/etc.json
```

# Test client ACME (TLS)
Requirements: relative path to [bee2evp](https://github.com/bcrypto/bee2evp) 
build environment is set in local environment root:
```
echo "BEE2EVP_PATH=../path/to/bee2evp" > ../.env
```
Start in TLS mode:
```bash
bash ../scripts/py.sh client.py config/tlsconfig.json
```