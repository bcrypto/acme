# ACME test kit

## What is ACME

ACME (Automatic Certificate Management Environment) is based on RFC 8555.
It is a part of STB 34.101.78. This repository contain test programs for
ACME realizations.

## Test programs:

- [Test server](server/README.md)
- [Test client](client/README.md)

## Docker: python with Bee2evp support
```
docker build --progress=plain -t btls/bee2evp-py .
docker push btls/bee2evp-py
```

## License

Test client and server are distributed under the Apache License version 2.0. 
See [Apache 2.0](http://www.apache.org/licenses/LICENSE-2.0) or 
[LICENSE](LICENSE.txt) for details.
