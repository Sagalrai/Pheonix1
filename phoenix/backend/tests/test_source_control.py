import io
import json
import os
import stat
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

from cryptography.fernet import Fernet

import source_control


class SourceControlTests(unittest.TestCase):
    def test_github_credentials_are_encrypted_and_decrypted(self):
        credential = "github_pat_test-credential"
        with patch.dict(
            os.environ,
            {"PHOENIX_CREDENTIAL_ENCRYPTION_KEY": Fernet.generate_key().decode("ascii")},
        ):
            ciphertext = source_control.encrypt_token(credential)
            self.assertNotEqual(ciphertext, credential)
            self.assertEqual(source_control.decrypt_token(ciphertext), credential)

    def test_repository_extraction_excludes_secrets_and_unsafe_entries(self):
        archive = io.BytesIO()
        with zipfile.ZipFile(archive, "w") as zipped:
            zipped.writestr("repo/lib/auth.js", "export function login() {}")
            zipped.writestr("repo/.env", "SECRET=do-not-extract")
            zipped.writestr("repo/../outside.txt", "outside")
            link = zipfile.ZipInfo("repo/lib/link.js")
            link.create_system = 3
            link.external_attr = (stat.S_IFLNK | 0o777) << 16
            zipped.writestr(link, "../../outside.txt")

        with tempfile.TemporaryDirectory(prefix="phoenix-source-test-") as directory:
            with patch.dict(os.environ, {"PHOENIX_SOURCE_ROOT": directory}), \
                 patch.object(source_control, "_archive", return_value=archive.getvalue()):
                extracted = source_control.extract_repository("credential", "owner/repo", "main")
            self.assertEqual((extracted / "lib/auth.js").read_text(), "export function login() {}")
            self.assertFalse((extracted / ".env").exists())
            self.assertFalse((extracted / "lib/link.js").exists())
            self.assertFalse((Path(directory) / "outside.txt").exists())

    def test_github_classic_write_scope_is_rejected(self):
        repositories = [{"full_name": "owner/repo", "private": True}]
        with patch.object(
            source_control,
            "_api",
            return_value=(200, {"X-OAuth-Scopes": "repo"}, json.dumps(repositories).encode()),
        ):
            with self.assertRaisesRegex(source_control.SourceConnectionError, "read-only"):
                source_control.repositories("credential")


if __name__ == "__main__":
    unittest.main()
