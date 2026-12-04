import unittest

from poc import accounting_probe as probe


class ProtocolTests(unittest.TestCase):
    def test_origin_requires_explicit_https_origin(self):
        self.assertEqual(probe.parse_origin("https://localhost:19443/").authority,
                         "localhost:19443")
        for value in ("http://localhost", "https://user:pass@localhost/",
                      "https://localhost/private", "https://localhost/?next=1",
                      "https://[::1]/", "https://localhost:0"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                probe.parse_origin(value)

    def test_frame_encoding(self):
        encoded = probe.update(149, probe.MAX_WINDOW)
        self.assertEqual(encoded, bytes.fromhex("0000040800000000957fffffff"))
        with self.assertRaises(ValueError):
            probe.frame(probe.DATA, 0, 0x80000000)

    def test_hpack_integer_boundaries(self):
        self.assertEqual(probe.hpack_integer(10, 5), b"\x0a")
        self.assertEqual(probe.hpack_integer(1337, 5), b"\x1f\x9a\x0a")

    def test_flight_is_bounded_and_has_no_amplifier(self):
        flight = probe.accounting_flight("vulnerable")
        self.assertEqual(len(flight), probe.FLIGHT_PLAINTEXT_BYTES)
        frames = []
        remaining = flight
        while remaining:
            length = int.from_bytes(remaining[:3], "big")
            frames.append((remaining[3], int.from_bytes(remaining[5:9], "big")))
            remaining = remaining[9 + length:]
        self.assertEqual(frames, [(probe.HEADERS, 153), (probe.WINDOW_UPDATE, 0),
                         (probe.WINDOW_UPDATE, 0), (probe.WINDOW_UPDATE, 149),
                         (probe.WINDOW_UPDATE, 151), (probe.SETTINGS, 0),
                         (probe.WINDOW_UPDATE, 0), (probe.SETTINGS, 0),
                         (probe.HEADERS, 155)])

    def test_incremental_frame_parser(self):
        connection = probe.Connection.__new__(probe.Connection)
        connection.frames = []
        connection.buffer = bytearray()
        connection.received_bytes = 0
        encoded = probe.frame(probe.PING, probe.ACK, 0, probe.SYNC)
        connection.remember(encoded[:5])
        self.assertEqual(connection.frames, [])
        connection.remember(encoded[5:])
        self.assertEqual(connection.frames, [probe.Frame(probe.PING, probe.ACK, 0, probe.SYNC)])

    def test_goaway_error_is_reported_without_claiming_success(self):
        frames = [probe.Frame(probe.GOAWAY, 0, 0, bytes.fromhex("0000009900000003"))]
        self.assertEqual(probe.goaway_error(frames), probe.FLOW_CONTROL_ERROR)
        self.assertIsNone(probe.goaway_error([]))
        with self.assertRaises(probe.OracleNotObserved):
            probe.check_accounting_oracle(frames)


class OracleTests(unittest.TestCase):
    def valid_frames(self):
        return [probe.Frame(probe.DATA, probe.END_STREAM, 1, b"A" * 896),
                probe.Frame(probe.RST_STREAM, 0, 149, b"\x00\x00\x00\x03"),
                probe.Frame(probe.RST_STREAM, 0, 151, b"\x00\x00\x00\x03"),
                probe.Frame(probe.DATA, probe.END_STREAM, 155, b"A" * 10)]

    def test_complete_oracle(self):
        self.assertEqual(probe.check_accounting_oracle(self.valid_frames()),
                         {"reset_streams": [149, 151], "released_bytes": 10})

    def test_reset_alone_is_not_proof(self):
        with self.assertRaises(probe.OracleNotObserved):
            probe.check_accounting_oracle(self.valid_frames()[:-1])

    def test_one_reset_is_not_proof(self):
        with self.assertRaises(probe.OracleNotObserved):
            probe.check_accounting_oracle(self.valid_frames()[::2])

    def test_wrong_bytes_are_not_proof(self):
        frames = self.valid_frames()
        frames[-1] = probe.Frame(probe.DATA, probe.END_STREAM, 155, b"B" * 10)
        with self.assertRaises(probe.OracleNotObserved):
            probe.check_accounting_oracle(frames)

    def test_unfinished_data_is_not_proof(self):
        frames = self.valid_frames()
        frames[-1] = probe.Frame(probe.DATA, 0, 155, b"A" * 10)
        with self.assertRaises(probe.OracleNotObserved):
            probe.check_accounting_oracle(frames)
