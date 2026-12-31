import hashlib
import unittest
from unittest.mock import Mock, patch

from uplinks import RECEIPT, SEGMENT, receive


class UplinkTiming(unittest.TestCase):
    def test_partial_reads_and_startup_do_not_distort_segment_times(self):
        # The second read crosses a boundary. The first segment is slow,
        # then one of the remaining 23 takes much longer than the rest.
        block = bytes(SEGMENT)
        parts = [block[:1], block, block[1:]] + [block] * 22
        times = [1, 80, 81, *range(82, 103), 139]
        sock = Mock()
        sock.recv.side_effect = parts
        with patch("uplinks.time.monotonic_ns", side_effect=times):
            result = receive(sock, 24 * SEGMENT)
        digest = hashlib.sha256(b"".join(parts)).digest()
        self.assertEqual(RECEIPT.unpack(RECEIPT.pack(*result)), (digest, 1, 1, 37, 79))
