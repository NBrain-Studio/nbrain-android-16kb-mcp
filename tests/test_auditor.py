import struct, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from nbrain_android_16kb_mcp import audit_elf64_bytes

class TestAndroid16KBMCP(unittest.TestCase):
    def _make_elf(self, align):
        eh = bytearray(64)
        eh[0:4] = b"\x7fELF"; eh[4] = 2; eh[5] = 1; eh[6] = 1
        struct.pack_into("<HHIQQQIHHHHHH", eh, 16, 3, 183, 1, 0, 64, 0, 0, 64, 56, 1, 0, 0, 0)
        ph = struct.pack("<IIQQQQQQ", 1, 5, 0x4000, 0x4000, 0x4000, 0x1000, 0x1000, align)
        return bytes(eh) + ph

    def test_16kb_and_4kb(self):
        self.assertTrue(audit_elf64_bytes(self._make_elf(16384))["compliant"])
        self.assertFalse(audit_elf64_bytes(self._make_elf(4096))["compliant"])

if __name__ == "__main__":
    unittest.main()
