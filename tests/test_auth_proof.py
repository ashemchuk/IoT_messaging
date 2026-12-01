import unittest

from cs_proto.session import proof


class ProofTests(unittest.TestCase):
    # Сверяет HMAC с эталонным вектором для выбранного порядка байтов.
    def test_AT8_domain_and_big_endian(self):
        self.assertEqual(
            proof(bytes(range(32)), 0x01020304, bytes(range(16))).hex(),
            'afb517de0d9b59faf0e491b279866ee994f3bf4675e7606ed691f8683e13aed1',
        )

    # Проверяет, что разные одноразовые вызовы дают разные доказательства.
    def test_AT10_distinct_challenges(self):
        self.assertNotEqual(proof(bytes(32), 1, bytes(16)), proof(bytes(32), 1, bytes([1]) * 16))
