import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch, Mock

from phonekeyd.scan_enroll import decode_qr_image
from phonekeyd.multitenant import PhoneKeyError


class DecodeQrImageTests(unittest.TestCase):
    def test_requires_zbarimg(self):
        with patch("phonekeyd.scan_enroll.shutil.which", return_value=None):
            with self.assertRaisesRegex(PhoneKeyError, "zbarimg not found"):
                decode_qr_image(Path("not-used.png"))

    def test_reject_missing_image(self):
        with tempfile.TemporaryDirectory() as tmp:
            missing = Path(tmp) / "missing.png"
            with patch("phonekeyd.scan_enroll.shutil.which", return_value="/usr/bin/zbarimg"):
                with self.assertRaisesRegex(PhoneKeyError, "does not exist"):
                    decode_qr_image(missing)

    def test_decodes_image(self):
        with tempfile.TemporaryDirectory() as tmp:
            image = Path(tmp) / "qr.png"
            image.write_bytes(b"test")
            completed = Mock(returncode=0, stdout='{"type":"phonekey-enroll-v1"}\n', stderr="")
            with patch("phonekeyd.scan_enroll.shutil.which", return_value="/usr/bin/zbarimg"), \
                 patch("phonekeyd.scan_enroll.subprocess.run", return_value=completed):
                self.assertEqual(decode_qr_image(image), '{"type":"phonekey-enroll-v1"}')

    def test_rejects_nonzero_decoder_exit(self):
        with tempfile.TemporaryDirectory() as tmp:
            image = Path(tmp) / "qr.png"
            image.write_bytes(b"test")
            completed = Mock(returncode=1, stdout="", stderr="no symbols")
            with patch("phonekeyd.scan_enroll.shutil.which", return_value="/usr/bin/zbarimg"), \
                 patch("phonekeyd.scan_enroll.subprocess.run", return_value=completed):
                with self.assertRaisesRegex(PhoneKeyError, "no QR code"):
                    decode_qr_image(image)


if __name__ == "__main__":
    unittest.main()
