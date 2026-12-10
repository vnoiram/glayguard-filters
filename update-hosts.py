#!/usr/bin/env python3
"""Find recent upstream DNS blocklist additions and optionally publish them."""

import argparse
import fcntl
import json
import re
import shutil
import subprocess
import sys
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.parse import urlencode
from urllib.request import Request, urlopen

ROOT = Path(__file__).resolve().parent
UPSTREAM = "ShadowWhisperer/BlockLists"
SOURCES = {
    "Malware": "admalware.txt",
    "Ads": "admalware.txt",
    "Adult": "porn.txt",
    "Gambling": "gambling.txt",
    "Shock": "shock.txt",
}
MERGED = "all-filters.txt"
LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
SIMPLE_RULE = re.compile(r"(@@)?\|\|([^\s]+?)\^")
IGNORE_PREFIX = "# update-hosts-ignore:"
RESERVED_SUFFIXES = {
    "arpa",
    "example",
    "internal",
    "invalid",
    "lan",
    "local",
    "localhost",
    "onion",
    "test",
}


def hostname(value):
    host = value.strip().removesuffix(".").lower()
    labels = host.split(".")
    if (
        len(host) > 253
        or len(labels) < 2
        or (not labels[-1].isalpha() and not labels[-1].startswith("xn--"))
        or labels[-1] in RESERVED_SUFFIXES
    ):
        return None
    return host if all(LABEL.fullmatch(label) for label in labels) else None


def download(url):
    request = Request(url, headers={"User-Agent": "glayguard-filters-host-update"})
    try:
        with urlopen(request, timeout=30) as response:
            return response.read().decode("utf-8-sig")
    except (OSError, UnicodeError) as error:
        raise RuntimeError(f"取得に失敗しました。{url} ({error})") from error


def revision(until=None):
    query = {"sha": "master", "per_page": 1}
    if until is not None:
        query["until"] = until.strftime("%Y-%m-%dT%H:%M:%SZ")
    data = json.loads(
        download(f"https://api.github.com/repos/{UPSTREAM}/commits?" + urlencode(query))
    )
    if not data and until is not None:
        raise RuntimeError("比較元の履歴がありません。--days を短くしてください。")
    if not isinstance(data, list) or not data:
        raise RuntimeError("GitHub からコミット履歴を取得できませんでした。")
    sha = data[0].get("sha", "")
    if not re.fullmatch(r"[a-f0-9]{40}", sha):
        raise RuntimeError("GitHub のコミット履歴の形式が変わりました。")
    return sha


def source_url(source, sha):
    return f"https://github.com/{UPSTREAM}/blob/{sha}/Lists/{source}"


def source_hosts(source, sha):
    url = f"https://raw.githubusercontent.com/{UPSTREAM}/{sha}/Lists/{source}"
    hosts = {
        host
        for line in download(url).splitlines()
        if (host := hostname(line.partition("#")[0]))
    }
    if not hosts:
        raise RuntimeError(f"有効なホストを取得できませんでした。{url}")
    return hosts


def suffixes(host):
    while "." in host:
        yield host
        host = host.partition(".")[2]


def local_rules():
    blocked = set()
    excluded = set()
    for path in ROOT.glob("*.txt"):
        if path.name == MERGED:
            continue
        for line in path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line.startswith(IGNORE_PREFIX):
                host = hostname(line.removeprefix(IGNORE_PREFIX))
                if host is None:
                    raise RuntimeError(f"{path.name} の除外ホストが不正です。")
                excluded.add(host)
            elif (match := SIMPLE_RULE.fullmatch(line)) and (
                host := hostname(match[2])
            ):
                (excluded if match[1] else blocked).add(host)
    return blocked, excluded


def classify(before, latest):
    if before == latest:
        return {}

    blocked, excluded = local_rules()
    # A candidate parent rule would also block the children of an excluded host.
    excluded_parents = {part for host in excluded for part in suffixes(host)}
    candidates = {}
    for source in SOURCES:
        for host in source_hosts(source, latest) - source_hosts(source, before):
            candidates.setdefault(host, source)

    additions = defaultdict(list)
    for host in sorted(candidates, key=lambda name: (name.count("."), name)):
        ancestors = set(suffixes(host))
        if host in excluded_parents or ancestors & excluded or ancestors & blocked:
            continue
        additions[candidates[host]].append(host)
        blocked.add(host)
    return dict(additions)


def git(*args, capture=False):
    return subprocess.run(
        ["git", *args],
        cwd=ROOT,
        check=True,
        text=True,
        stdout=subprocess.PIPE if capture else sys.stderr,
    ).stdout


def clean_checkout():
    if git("status", "--porcelain", "--untracked-files=no", capture=True):
        raise RuntimeError("追記前に作業中の変更をコミットするか退避してください。")
    tracked = set(git("ls-files", "-z", capture=True).split("\0"))
    lists = sorted(ROOT.glob("*.txt"))
    for path in lists:
        if path.name not in tracked or path.is_symlink() or not path.is_file():
            raise RuntimeError(
                f"ビルド対象に追跡済みの通常ファイルを使ってください。{path.name}"
            )
    return lists


def prepare_build(directory, lists, additions, latest):
    for path in lists:
        shutil.copy2(path, directory / path.name)
    shutil.copy2(ROOT / "build.sh", directory)
    changed = {MERGED}
    for source, hosts in additions.items():
        name = SOURCES[source]
        path = directory / name
        data = path.read_bytes()
        if data and not data.endswith(b"\n"):
            data += b"\n"
        rules = "\n".join(f"||{host}^" for host in hosts)
        block = f"\n# Source: {source_url(source, latest)}\n{rules}\n"
        path.write_bytes(data + block.encode("utf-8"))
        changed.add(name)
    subprocess.run(["./build.sh"], cwd=directory, check=True, stdout=sys.stderr)
    return sorted(changed)


def publish(additions, latest, remote, expected_head):
    lock = Path(
        git(
            "rev-parse",
            "--path-format=absolute",
            "--git-path",
            "update-hosts.lock",
            capture=True,
        ).strip()
    )
    with lock.open("a") as lock_file:
        try:
            fcntl.flock(lock_file, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as error:
            raise RuntimeError("別のホスト更新が進行中です。") from error

        lists = clean_checkout()
        ref = git("symbolic-ref", "HEAD", capture=True).strip()
        branch = ref.removeprefix("refs/heads/")
        head = git("rev-parse", "HEAD", capture=True).strip()
        if head != expected_head:
            raise RuntimeError(
                "候補の抽出中に HEAD が変わりました。再実行してください。"
            )
        remote_head = git(
            "ls-remote", "--exit-code", "--heads", "--", remote, ref, capture=True
        ).split()
        if remote_head != [head, ref]:
            raise RuntimeError(f"公開前に {remote} の {branch} と同期してください。")
        print(f"公開先 {remote}/{branch}", file=sys.stderr)
        with TemporaryDirectory(prefix=".update-hosts-", dir=ROOT) as temporary:
            directory = Path(temporary)
            paths = prepare_build(directory, lists, additions, latest)
            if (
                clean_checkout() != lists
                or git("rev-parse", "HEAD", capture=True).strip() != head
                or git("symbolic-ref", "HEAD", capture=True).strip() != ref
            ):
                raise RuntimeError(
                    "ビルド中に作業ツリーが変わりました。再実行してください。"
                )
            for path in paths:
                (directory / path).replace(ROOT / path)
            git("diff", "--check", "--", *paths)
            git(
                "commit", "-m", "chore(filters): import recent host rules", "--", *paths
            )
        commit = git("rev-parse", "HEAD", capture=True).strip()
        try:
            git("push", "--no-follow-tags", "--", remote, f"{commit}:{ref}")
        except subprocess.CalledProcessError as error:
            raise RuntimeError(
                f"コミット {commit} は作成済みです。push を再試行してください。"
            ) from error


def main():
    parser = argparse.ArgumentParser(
        description="公開 DNS リストの最近の追加ホストを調べ、カテゴリ別に表示します。",
        epilog="例  ./update-hosts.py --days 3  /  ./update-hosts.py --publish",
    )
    parser.add_argument("--days", type=int, default=7, help="比較する日数（既定 7）")
    parser.add_argument(
        "--publish",
        action="store_true",
        help="追記、ビルド、コミット、現在のブランチへの push を実行",
    )
    parser.add_argument("--remote", default="origin", help="push 先（既定 origin）")
    args = parser.parse_args()
    if not 1 <= args.days <= 365:
        parser.error("--days は 1 から 365 の範囲で指定してください。")

    try:
        cutoff = datetime.now(timezone.utc) - timedelta(days=args.days)
        latest = revision()
        before = revision(cutoff)
        expected_head = (
            git("rev-parse", "HEAD", capture=True).strip() if args.publish else None
        )
        additions = classify(before, latest)
        for source, hosts in additions.items():
            for host in hosts:
                print(f"{SOURCES[source]}\t{host}\t{source_url(source, latest)}")
        count = sum(map(len, additions.values()))
        print(f"候補 {count} 件（直近 {args.days} 日の上流差分）", file=sys.stderr)
        if args.publish and additions:
            sys.stdout.flush()
            publish(additions, latest, args.remote, expected_head)
    except (RuntimeError, OSError, ValueError, subprocess.CalledProcessError) as error:
        print(f"エラー  {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
