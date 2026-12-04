from pathlib import Path
import subprocess
import tempfile
import unittest

from tools import check_public_release as guard


class ReleaseGuardTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        subprocess.run(["git", "init", "-q", str(self.root)], check=True)
        (self.root / "tools").mkdir()
        (self.root / "README.md").write_text("Public research\n")
        self.allow("README.md", guard.ALLOWLIST)

    def allow(self, *names):
        (self.root / guard.ALLOWLIST).write_text("\n".join(sorted(names)) + "\n")

    def test_clean_tree(self):
        self.assertEqual(guard.inspect_tree(self.root), ([], 2))

    def test_unknown_file_is_rejected(self):
        (self.root / "draft.md").write_text("Private draft\n")
        self.assertIn("not allowlisted: draft.md", guard.inspect_tree(self.root)[0])

    def test_forced_add_of_ignored_private_file_is_rejected(self):
        (self.root / ".gitignore").write_text("runs/\n")
        self.allow(".gitignore", "README.md", guard.ALLOWLIST)
        (self.root / "runs").mkdir()
        (self.root / "runs/proof.json").write_text("{}\n")
        self.assertEqual(guard.inspect_tree(self.root)[0], [])
        guard.git(self.root, "add", "-f", "runs/proof.json")
        self.assertIn("forbidden path: runs/proof.json", guard.inspect_tree(self.root)[0])

    def test_private_paths_cannot_be_allowlisted(self):
        (self.root / "expl.sh").write_text("exit 0\n")
        self.allow("README.md", "expl.sh", guard.ALLOWLIST)
        self.assertIn("forbidden path: expl.sh", guard.inspect_tree(self.root)[0])

    def test_symlink_is_rejected(self):
        (self.root / "README.md").unlink()
        (self.root / "README.md").symlink_to("tools/public-files.txt")
        self.assertIn("symlink not permitted: README.md", guard.inspect_tree(self.root)[0])

    def test_staged_secret_is_rejected_even_if_worktree_is_clean(self):
        marker = "-----" + "BEGIN PRIVATE KEY" + "-----\n"
        (self.root / "README.md").write_text(marker)
        guard.git(self.root, "add", "README.md")
        (self.root / "README.md").write_text("Public research\n")
        self.assertIn("index:README.md: possible private key", guard.inspect_tree(self.root)[0])

    def test_paths_cannot_escape(self):
        for name in ("../private/secret", "/tmp/secret", "docs/../secret", "docs\\secret"):
            with self.subTest(name=name):
                self.assertFalse(guard.safe_relative(name))
