# Copyright (C) 2015  JWCrypto Project Contributors - see LICENSE file

import unittest

from jwcrypto import jwa
from jwcrypto import jwk
from jwcrypto import jws
from jwcrypto.common import base64url_decode, base64url_encode
from jwcrypto.common import json_encode


class TestBignSigning(unittest.TestCase):

    def test_bign_signing_and_verification(self):
        specs = (
            ('BIGNS128', 32, 64, 48),
            ('BIGNS192', 48, 96, 72),
            ('BIGNS256', 64, 128, 96),
        )
        if 'BIGNS128' not in jwk.ImplementedOkpCurves:
            self.skipTest('BIGN signatures are not supported')
        payload = b'BIGN JWS payload'
        for alg, priv_len, pub_len, sig_len in specs:
            key = jwk.JWK.generate(kty='OKP', crv=alg)
            self.assertEqual(key['kty'], 'OKP')
            self.assertEqual(key['crv'], alg)
            self.assertEqual(len(base64url_decode(key['d'])), priv_len)
            self.assertEqual(len(base64url_decode(key['x'])), pub_len)

            reloaded = jwk.JWK.from_json(key.export())
            self.assertEqual(reloaded['d'], key['d'])
            self.assertEqual(reloaded['x'], key['x'])

            token = jws.JWS(payload)
            token.add_signature(key, None, json_encode({'alg': alg}), None)
            compact = token.serialize(compact=True)
            signature = base64url_decode(compact.split('.')[2])
            self.assertEqual(len(signature), sig_len)

            verify = jws.JWS()
            verify.deserialize(compact)
            verify.verify(key.public())
            self.assertEqual(verify.payload, payload)

            verify_priv = jws.JWS()
            verify_priv.deserialize(compact, reloaded)
            self.assertTrue(verify_priv.is_valid)

        key128 = jwk.JWK.generate(kty='OKP', crv='BIGNS128')
        mismatch = jws.JWS(payload)
        with self.assertRaises(jwa.InvalidJWEKeyType):
            mismatch.add_signature(
                key128, None, json_encode({'alg': 'BIGNS256'}), None)

        token = jws.JWS(payload)
        token.add_signature(
            key128, None, json_encode({'alg': 'BIGNS128'}), None)
        compact = token.serialize(compact=True)
        head, body, sig = compact.split('.')
        flipped = bytearray(base64url_decode(sig))
        flipped[0] ^= 0x01
        tampered = '.'.join((head, body, base64url_encode(bytes(flipped))))
        bad = jws.JWS()
        with self.assertRaises(jws.InvalidJWSSignature):
            bad.deserialize(tampered, key128.public())


if __name__ == '__main__':
    unittest.main()
