import json
import tempfile
import unittest
import warnings
import zipfile
from pathlib import Path
from audit_package import REQUIRED, inventory, compare


class PackageAuditTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / 'own.apk'

    def write(self, extra=(), missing=()):
        with zipfile.ZipFile(self.path, 'w') as out:
            for name in sorted(REQUIRED - set(missing)):
                out.writestr(name, b'own fixture ' + name.encode())
            for name, data in extra:
                entry = zipfile.ZipInfo(name)
                entry.filename = name  # Preserve hostile separators even on Windows.
                out.writestr(entry, data)

    def test_inventory_and_changed_resource(self):
        self.write([('res/drawable/own.xml', b'old'), ('lib/arm64-v8a/libown.so', b'fixture')])
        before = inventory(self.path, ['arm64-v8a'])
        self.write([('res/drawable/own.xml', b'new')])
        result = compare(inventory(self.path), json.loads(json.dumps(before)))
        self.assertEqual(result, {'added': [], 'removed': ['lib/arm64-v8a/libown.so'], 'changed': ['res/drawable/own.xml']})
        self.assertFalse(before['signatureChecked'])
        self.assertFalse(before['sourceMatchChecked'])

    def test_missing_entries_and_abi(self):
        self.write(missing=['resources.arsc'])
        with self.assertRaisesRegex(ValueError, 'Full APK'): inventory(self.path)
        self.write()
        with self.assertRaisesRegex(ValueError, 'ABI'): inventory(self.path, ['arm64-v8a'])

    def test_duplicate_entries(self):
        with warnings.catch_warnings():
            warnings.simplefilter('ignore', UserWarning)
            self.write([('classes.dex', b'duplicate')])
        with self.assertRaisesRegex(ValueError, 'Duplicate'): inventory(self.path)

    def test_path_and_symlink(self):
        for name in ('../outside', '/absolute', 'C:/absolute', 'res\\file'):
            self.write([(name, b'x')])
            with self.assertRaisesRegex(ValueError, 'Unsafe'): inventory(self.path)
        self.write()
        with zipfile.ZipFile(self.path, 'a') as out:
            entry = zipfile.ZipInfo('link');entry.external_attr = 0o120777 << 16
            out.writestr(entry, 'target')
        with self.assertRaisesRegex(ValueError, 'Unsafe'): inventory(self.path)

    def test_crc_failure_and_no_extraction(self):
        self.write([('res/own', b'CORRUPT_ME')])
        self.path.write_bytes(self.path.read_bytes().replace(b'CORRUPT_ME', b'CORRUPT_NO'))
        with self.assertRaises(zipfile.BadZipFile): inventory(self.path)
        self.assertEqual(list(Path(self.temp.name).iterdir()), [self.path])


if __name__ == '__main__': unittest.main()
