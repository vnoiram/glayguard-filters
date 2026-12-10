import importlib.util
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

PROJECT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location(
    "update_hosts", PROJECT / "update-hosts.py"
)
update_hosts = importlib.util.module_from_spec(spec)
spec.loader.exec_module(update_hosts)


class HostUpdateTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)
        self.repo = self.directory / "checkout"
        self.repo.mkdir()
        root = patch.object(update_hosts, "ROOT", self.repo)
        root.start()
        self.addCleanup(root.stop)

    def run_command(self, *args):
        return subprocess.check_output(args, cwd=self.repo, text=True).strip()

    def prepare_checkout(self, broken_build=False):
        remote = self.directory / "remote.git"
        self.run_command("git", "init", "-q", "--bare", str(remote))
        self.run_command("git", "init", "-q", "-b", "master")
        hooks = self.directory / "hooks"
        hooks.mkdir()
        self.run_command("git", "config", "core.hooksPath", str(hooks))
        self.run_command("git", "config", "user.name", "Test")
        self.run_command("git", "config", "user.email", "test@example.com")

        (self.repo / "admalware.txt").write_text("||old.example.com^", encoding="utf-8")
        if broken_build:
            build = self.repo / "build.sh"
            build.write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
            build.chmod(0o755)
        else:
            shutil.copy2(PROJECT / "build.sh", self.repo)
            self.run_command("./build.sh")

        self.run_command("git", "add", ".")
        self.run_command("git", "commit", "-qm", "Initial filters")
        self.run_command("git", "remote", "add", "origin", str(remote))
        self.run_command("git", "push", "-q", "origin", "master")
        return remote

    def test_validates_and_normalizes_hostname(self):
        self.assertEqual(update_hosts.hostname(" NEW.Example.com. "), "new.example.com")
        for value in (
            "*.example.com",
            "127.0.0.1",
            "example.com/path",
            "https://example.com",
            "name.local",
            "bad-.com",
            "rules.com^",
        ):
            with self.subTest(value=value):
                self.assertIsNone(update_hosts.hostname(value))

    def test_reads_plain_hosts_with_inline_comments(self):
        with patch.object(
            update_hosts,
            "download",
            return_value=(
                "# Header\nNEW.EXAMPLE.COM   # Details\n"
                "second.example.com\nnot-a-domain\n"
            ),
        ):
            self.assertEqual(
                update_hosts.source_hosts("Shock", "a" * 40),
                {"new.example.com", "second.example.com"},
            )

    def test_classifies_recent_additions_and_excludes_duplicates(self):
        (self.repo / "phishing.txt").write_text(
            "||existing.example.com^\n@@||allowed.example.org^\n"
            "# update-hosts-ignore: removed.example.com\n",
            encoding="utf-8",
        )
        (self.repo / "all-filters.txt").write_text(
            "||new.example.com^", encoding="utf-8"
        )
        snapshots = {
            "Ads": {
                "old.example.com",
                "new.example.com",
                "child.new.example.com",
                "child.existing.example.com",
                "example.org",
                "child.allowed.example.org",
                "removed.example.com",
            },
            "Malware": {"new.example.com"},
            "Gambling": {"casino.example.com"},
        }

        def source_hosts(source, sha):
            if sha == "before":
                return {"old.example.com"} if source == "Ads" else set()
            return snapshots.get(source, set())

        with patch.object(update_hosts, "source_hosts", side_effect=source_hosts):
            self.assertEqual(
                update_hosts.classify("before", "latest"),
                {
                    "Malware": ["new.example.com"],
                    "Gambling": ["casino.example.com"],
                },
            )

    def test_publish_builds_commits_and_pushes_together(self):
        remote = self.prepare_checkout()
        (self.repo / "unrelated.md").write_text("local", encoding="utf-8")
        original_head = self.run_command("git", "rev-parse", "HEAD")
        additions = {"Ads": ["new.example.com"]}
        update_hosts.publish(additions, "a" * 40, "origin", original_head)
        with self.assertRaisesRegex(RuntimeError, "HEAD"):
            update_hosts.publish(additions, "a" * 40, "origin", original_head)

        head = self.run_command("git", "rev-parse", "HEAD")
        self.assertEqual(
            self.run_command(
                "git", "--git-dir", str(remote), "rev-parse", "refs/heads/master"
            ),
            head,
        )
        self.assertEqual(
            self.run_command(
                "git", "diff-tree", "--no-commit-id", "--name-only", "-r", "HEAD"
            ).splitlines(),
            ["admalware.txt", "all-filters.txt"],
        )
        self.assertIn("||old.example.com^\n", (self.repo / "admalware.txt").read_text())
        self.assertIn(
            "||new.example.com^\n", (self.repo / "all-filters.txt").read_text()
        )
        self.assertEqual(
            self.run_command("git", "status", "--porcelain"), "?? unrelated.md"
        )

    def test_build_failure_leaves_checkout_and_remote_untouched(self):
        remote = self.prepare_checkout(broken_build=True)
        head = self.run_command("git", "rev-parse", "HEAD")
        with self.assertRaises(subprocess.CalledProcessError):
            update_hosts.publish({"Ads": ["new.example.com"]}, "a" * 40, "origin", head)
        self.assertEqual(self.run_command("git", "status", "--porcelain"), "")
        self.assertEqual(self.run_command("git", "rev-parse", "HEAD"), head)
        self.assertEqual(
            self.run_command(
                "git", "--git-dir", str(remote), "rev-parse", "refs/heads/master"
            ),
            head,
        )


if __name__ == "__main__":
    unittest.main()
