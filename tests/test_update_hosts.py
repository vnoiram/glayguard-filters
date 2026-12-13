import importlib.util
import io
import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import call, patch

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
                {"new.example.com": "Details", "second.example.com": ""},
            )

    def test_classifies_recent_additions_and_excludes_duplicates(self):
        (self.repo / "phishing.txt").write_text(
            "||existing.example.com^\n||old-child.new.example.com^\n@@||allowed.example.org^\n"
            "# update-hosts-ignore: removed.example.com\n",
            encoding="utf-8",
        )
        (self.repo / "all-filters.txt").write_text(
            "||new.example.com^", encoding="utf-8"
        )
        snapshots = {
            "Ads": {
                "old.example.com": "",
                "new.example.com": "Feed annotation",
                "child.new.example.com": "",
                "child.existing.example.com": "",
                "example.org": "",
                "child.allowed.example.org": "",
                "removed.example.com": "",
            },
            "Malware": {"new.example.com": ""},
            "Adult": {"new.example.com": ""},
            "Gambling": {"casino.example.com": ""},
        }

        def source_hosts(source, sha):
            if sha == "before":
                return {
                    "Ads": {"old.example.com": ""},
                    "Adult": {"new.example.com": ""},
                }.get(source, {})
            return snapshots.get(source, {})

        with patch.object(update_hosts, "source_hosts", side_effect=source_hosts):
            candidates = update_hosts.classify("before", "latest")

        self.assertEqual(
            [item.host for item in candidates],
            [
                "new.example.com",
                "child.new.example.com",
                "casino.example.com",
            ],
        )
        first = candidates[0]
        self.assertEqual(first.target, "admalware.txt")
        self.assertEqual(first.added_in, ("Malware", "Ads"))
        self.assertEqual(first.sources, ("Malware", "Ads", "Adult"))
        self.assertEqual(first.notes, (("Ads", "Feed annotation"),))
        self.assertEqual(first.existing_children, ("old-child.new.example.com",))
        self.assertEqual(first.candidate_children, 1)
        self.assertTrue(first.category_conflict)
        self.assertIn(
            "現在の掲載先 Malware・Ads・Adult", update_hosts.candidate_summary(first)
        )

    def test_review_publishes_only_confirmed_selection(self):
        candidate = update_hosts.Candidate(
            "ads.example.com", ("Ads",), ("Ads",), (), (), 0
        )
        other = update_hosts.Candidate(
            "other.example.com", ("Ads",), ("Ads",), (), (), 0
        )
        for answer, expected in (("y", {"Ads": ["other.example.com"]}), ("", {})):
            with (
                self.subTest(answer=answer),
                patch("sys.argv", ["update-hosts.py", "--publish"]),
                patch("sys.stdin", isatty=lambda: True),
                patch("sys.stderr", new_callable=io.StringIO) as output,
                patch("builtins.input", side_effect=["1 2", "1", "f", answer]),
                patch.object(
                    update_hosts, "revision", side_effect=["latest", "before"]
                ),
                patch.object(update_hosts, "classify", return_value=[candidate, other]),
                patch.object(update_hosts, "git", return_value="head"),
                patch.object(update_hosts, "publish") as publish,
            ):
                self.assertEqual(update_hosts.main(), 0)
                self.assertIn("追記するルール 1 件", output.getvalue())
                if expected:
                    publish.assert_called_once_with(
                        expected, "latest", "origin", "head"
                    )
                else:
                    publish.assert_not_called()

    def test_virustotal_reads_domain_report_and_formats_distinct_scores(self):
        payload = {
            "data": {
                "attributes": {
                    "last_analysis_stats": {
                        "malicious": 2,
                        "suspicious": 1,
                        "undetected": 65,
                    },
                    "last_analysis_date": 0,
                    "reputation": -3,
                    "total_votes": {"malicious": 3, "harmless": 1},
                }
            }
        }
        response = io.BytesIO(json.dumps(payload).encode())
        response.status = 200
        comments = io.BytesIO(b'{"data":[]}')
        comments.status = 200
        with patch.object(update_hosts, "HTTPSConnection") as connect:
            connection = connect.return_value
            connection.getresponse.side_effect = [response, comments]
            report = update_hosts.virustotal_score("ads.example.com", "sample")
        self.assertEqual(
            connect.call_args_list, [call("www.virustotal.com", timeout=15)] * 2
        )
        self.assertEqual(
            connection.request.call_args_list,
            [
                call(
                    "GET",
                    "/api/v3/domains/ads.example.com",
                    headers={"x-apikey": "sample"},
                ),
                call(
                    "GET",
                    "/api/v3/domains/ads.example.com/comments?limit=10&relationships=author",
                    headers={"x-apikey": "sample"},
                ),
            ],
        )
        self.assertEqual(connection.close.call_count, 2)
        self.assertEqual(
            report,
            (
                "検査内訳  悪性 2 / 要注意 1 / 未検出 65",
                "コミュニティ評価 -3 / 最終検査 1970-01-01 00:00 UTC",
                "コミュニティ投票  悪性票 3 / 無害票 1",
                "詐欺関連語への言及  0 / 0 コメント",
            ),
        )

    def test_virustotal_distinguishes_missing_results_from_rate_limit(self):
        with patch.object(update_hosts, "HTTPSConnection") as connect:
            response = connect.return_value.getresponse.return_value
            response.status = 404
            self.assertEqual(
                update_hosts.virustotal_score("ads.example.com", "sample"),
                ("レポート未登録",),
            )
            response.status = 429
            with self.assertRaisesRegex(RuntimeError, "利用上限"):
                update_hosts.virustotal_score("ads.example.com", "sample")

    def test_comment_summary_counts_mentions_and_deduplicates_known_accounts(self):
        author = {"author": {"data": {"id": "reviewer"}}}
        payload = {
            "data": [
                {
                    "attributes": {"text": "This looks like a scam."},
                    "relationships": author,
                },
                {"attributes": {"text": "詐欺サイトの疑い"}, "id": "comment-2"},
                {"attributes": {"text": "Not phishing"}, "id": "comment-3"},
                {"attributes": {"text": "Phishing mentioned"}, "id": "comment-4"},
                {"attributes": {"text": "Unrelated https://scam.example.com/test"}},
            ],
            "links": {"next": "https://www.virustotal.com/example"},
        }
        with patch.object(
            update_hosts,
            "virustotal_get",
            side_effect=[
                {"data": {"id": "reviewer"}},
                None,
            ],
        ) as get:
            summary = update_hosts.comment_summary(payload, "sample")
        self.assertEqual(
            get.call_args_list,
            [
                call("/api/v3/comments/comment-2/relationships/author", "sample"),
                call("/api/v3/comments/comment-3/relationships/author", "sample"),
            ],
        )
        self.assertEqual(
            summary,
            "詐欺関連語への言及  4 / 5 コメント（続きあり）"
            " / 確認できた投稿アカウント 1 / 投稿者不明 2 コメント",
        )

    def test_comment_rate_limit_keeps_vote_summary(self):
        replies = [
            {"data": {"attributes": {"total_votes": {"malicious": 3}}}},
            RuntimeError("API の利用上限に達しました。"),
        ]
        with patch.object(update_hosts, "virustotal_get", side_effect=replies):
            report = update_hosts.virustotal_score("ads.example.com", "sample")
        self.assertIn("コミュニティ投票  悪性票 3 / 無害票 不明", report)
        self.assertIn(
            "公開コメントを取得できませんでした。API の利用上限に達しました。", report
        )

    def test_read_only_review_looks_up_only_the_requested_host_once(self):
        candidate = update_hosts.Candidate(
            "ads.example.com", ("Ads",), ("Ads",), (), (), 0
        )
        with (
            patch.dict(update_hosts.os.environ, {"VIRUSTOTAL_API_KEY": "sample"}),
            patch("sys.stderr", new_callable=io.StringIO) as output,
            patch("builtins.input", side_effect=["v 1", "v 1", "q"]),
            patch.object(
                update_hosts, "virustotal_score", return_value=("悪性 2",)
            ) as lookup,
        ):
            self.assertEqual(update_hosts.review([candidate], for_publish=False), [])
        lookup.assert_called_once_with("ads.example.com", "sample")
        self.assertIn("VirusTotal  悪性 2", output.getvalue())
        self.assertNotIn("選択確認", output.getvalue())

    def test_review_shows_report_link_without_key(self):
        candidate = update_hosts.Candidate(
            "ads.example.com", ("Ads",), ("Ads",), (), (), 0
        )
        with (
            patch.dict(update_hosts.os.environ, {"VIRUSTOTAL_API_KEY": ""}),
            patch("sys.stderr", new_callable=io.StringIO) as output,
            patch("builtins.input", side_effect=["v 1", "q"]),
            patch.object(update_hosts, "virustotal_score") as lookup,
        ):
            update_hosts.review([candidate], for_publish=False)
        lookup.assert_not_called()
        self.assertIn(
            "https://www.virustotal.com/gui/domain/ads.example.com", output.getvalue()
        )
        self.assertIn(
            "https://www.google.com/search?q=%22ads.example.com%22", output.getvalue()
        )

    def test_review_preserves_selection_when_paging(self):
        candidates = [
            update_hosts.Candidate(
                f"host{index}.example.com", ("Ads",), ("Ads",), (), (), 0
            )
            for index in range(11)
        ]
        with (
            patch("sys.stderr", new_callable=io.StringIO) as output,
            patch("builtins.input", side_effect=["1", "", "11", "b", "f", "y"]),
        ):
            self.assertEqual(
                update_hosts.review(candidates), [candidates[0], candidates[10]]
            )
        self.assertIn("1. [x] host0.example.com", output.getvalue())
        self.assertIn("11. [x] host10.example.com", output.getvalue())

    def test_preview_limits_rows_per_category(self):
        candidates = [
            update_hosts.Candidate(
                f"host{index}.example.com",
                ("Ads",),
                ("Ads",),
                (),
                (),
                0,
            )
            for index in range(12)
        ]
        with patch("sys.stdout", new_callable=io.StringIO) as output:
            update_hosts.show_overview(candidates, 7, "latest", preview=True)
        self.assertIn("12 件", output.getvalue())
        self.assertEqual(output.getvalue().count("→ admalware.txt"), 3)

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
