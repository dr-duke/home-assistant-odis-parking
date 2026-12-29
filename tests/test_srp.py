"""Synthetic reference values matched against the browser SRP implementation."""
import unittest

from custom_components.odis_parking.srp import (
    H, K_MULTIPLIER, G, N, client_proof, device_hash, password_x, public_a,
)


class SrpTests(unittest.TestCase):
    def test_reference_vector(self):
        x = password_x("0001021122334455", "test-user", "test-pw")
        private_a, private_b = 0x123456789ABCDEF, 0xFEDCBA987654321
        A = public_a(private_a)
        v = pow(G, x, N)
        B = format(K_MULTIPLIER * v + pow(G, private_b, N), "x")
        M1, M2, key = client_proof(A, B, private_a, x)
        self.assertEqual(M1, "6e745a51fe9465e1868f776c94be3d3647ee96acc7f3e1c1f76ebe089b95917a")
        self.assertEqual(M2, "a632f89f83de1b029ef5953d0a183b1cd34c39f1a8af3766096121f55619803c")
        self.assertEqual(key, "9bd95087f9f248f37c4e93a837789ea0a3e958dff221bd3fae8a14e8808064d4")
        shared_server = format(pow(int(A, 16) * pow(v, int(H(A + B), 16), N), private_b, N), "x")
        self.assertEqual(H(shared_server), key)
        self.assertNotEqual(client_proof(A, B, private_a, password_x("0001021122334455", "test-user", "wrong"))[0], M1)

    def test_device_vector(self):
        self.assertEqual(device_hash("Python probe|Linux|en-US|UTC|false|4|0"), "385786f5a4f5dd19")
