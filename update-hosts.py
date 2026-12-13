#!/usr/bin/env python3
"""Find recent upstream DNS blocklist additions and optionally publish them."""

import argparse
import fcntl
import json
import os
import re
import shutil
import subprocess
import sys
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from http.client import HTTPException, HTTPSConnection
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.parse import quote, urlencode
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
CATEGORIES = {
    "admalware": "広告・マルウェア",
    "porn": "アダルト",
    "gambling": "ギャンブル",
    "shock": "ショック",
}
MERGED = "all-filters.txt"
PAGE_SIZE = 10
VIRUSTOTAL_HOST = "www.virustotal.com"
SCAM_TERMS = re.compile(
    r"(?<![a-z0-9])(?:scams?|scammers?|scamming|frauds?|fraudulent|phish(?:ing)?)(?![a-z0-9])"
    r"|詐欺|フィッシング",
    re.IGNORECASE,
)
COMMENT_LIMIT = 10
AUTHOR_LOOKUP_LIMIT = 2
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
    hosts = {}
    for line in download(url).splitlines():
        value, _, comment = line.partition("#")
        if host := hostname(value):
            note = "".join(char for char in comment if char.isprintable()).strip()
            if note or host not in hosts:
                hosts[host] = note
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


@dataclass(frozen=True)
class Candidate:
    host: str
    sources: tuple[str, ...]
    added_in: tuple[str, ...]
    notes: tuple[tuple[str, str], ...]
    existing_children: tuple[str, ...]
    candidate_children: int

    @property
    def target(self):
        return SOURCES[self.added_in[0]]

    @property
    def category_conflict(self):
        return len({SOURCES[source] for source in self.sources}) > 1


def index_children(hosts):
    children = defaultdict(list)
    for host in sorted(hosts):
        for parent in suffixes(host.partition(".")[2]):
            children[parent].append(host)
    return children


def classify(before, latest):
    if before == latest:
        return []

    blocked, excluded = local_rules()
    excluded_parents = {part for host in excluded for part in suffixes(host)}
    snapshots = {}
    added_in = defaultdict(list)
    for source in SOURCES:
        current = source_hosts(source, latest)
        previous = source_hosts(source, before)
        snapshots[source] = current
        for host in current.keys() - previous.keys():
            added_in[host].append(source)

    eligible = {
        host
        for host in added_in
        if host not in excluded_parents
        and not any(
            parent in excluded or parent in blocked for parent in suffixes(host)
        )
    }
    existing_children = index_children(blocked)
    candidate_children = index_children(eligible)
    candidates = []
    for host in eligible:
        sources = tuple(source for source, hosts in snapshots.items() if host in hosts)
        notes = tuple(
            (source, snapshots[source][host])
            for source in sources
            if snapshots[source][host]
        )
        candidates.append(
            Candidate(
                host,
                sources,
                tuple(added_in[host]),
                notes,
                tuple(existing_children[host]),
                len(candidate_children[host]),
            )
        )
    return sorted(
        candidates,
        key=lambda item: (
            item.target,
            not item.category_conflict,
            not (item.existing_children or item.candidate_children),
            not item.notes,
            item.host,
        ),
    )


def candidate_summary(candidate):
    new_sources = "・".join(candidate.added_in)
    flags = [f"上流で追加 {new_sources}"]
    if candidate.sources != candidate.added_in:
        # Include listings that were already present outside the comparison window.
        flags.append("現在の掲載先 " + "・".join(candidate.sources))
    if candidate.category_conflict:
        flags.append("複数の追記先に該当")
    if candidate.existing_children or candidate.candidate_children:
        flags.append(
            f"子ホストも対象（既存 {len(candidate.existing_children)} / 候補 {candidate.candidate_children}）"
        )
    return " | ".join(flags)


def show_candidate(candidate, number=None, *, selected=None, output=None):
    prefix = f"{number:>4}. " if number is not None else "  "
    if selected is not None:
        mark = "x" if selected else " "
        prefix += f"[{mark}] "
    print(f"{prefix}{candidate.host} → {candidate.target}", file=output)
    print(f"      {candidate_summary(candidate)}", file=output)
    if candidate.existing_children:
        children = "、".join(candidate.existing_children[:3])
        more = " ほか" if len(candidate.existing_children) > 3 else ""
        print(f"      既存の子ルール  {children}{more}", file=output)
    for source, note in candidate.notes:
        print(f"      {source} の注記  {note}", file=output)


def show_overview(candidates, days, latest, *, preview):
    output = None if preview else sys.stderr
    print(f"上流の直近 {days} 日から {len(candidates)} 件", file=output)
    if not candidates:
        return
    for category, label in CATEGORIES.items():
        group = [item for item in candidates if item.target == f"{category}.txt"]
        if not group:
            continue
        conflict = sum(item.category_conflict for item in group)
        broad = sum(
            bool(item.existing_children or item.candidate_children) for item in group
        )
        notes = sum(bool(item.notes) for item in group)
        print(
            f"  {label} [{category}.txt]  {len(group)} 件"
            f"（複数カテゴリ {conflict} / 子ホストあり {broad} / 上流の注記あり {notes}）",
            file=output,
        )
        if preview:
            for item in group[:3]:
                show_candidate(item)
    print(
        f"出典スナップショット  https://github.com/{UPSTREAM}/tree/{latest}/Lists",
        file=output,
    )
    if preview:
        print("各カテゴリ最大3件を表示。全件は --tsv、Web 評価を調べるには --review。")


def virustotal_get(path, api_key):
    connection = HTTPSConnection(VIRUSTOTAL_HOST, timeout=15)
    try:
        connection.request("GET", path, headers={"x-apikey": api_key})
        response = connection.getresponse()
        if response.status == 404:
            return None
        if response.status == 429:
            raise RuntimeError("API の利用上限に達しました。")
        if response.status in (401, 403):
            raise RuntimeError("API キーまたはアクセス権を確認してください。")
        if response.status != 200:
            raise RuntimeError(
                f"レポートを取得できませんでした（HTTP {response.status}）。"
            )
        payload = json.load(response)
        if not isinstance(payload, dict):
            raise TypeError("invalid response object")
        return payload
    except (OSError, HTTPException, ValueError, TypeError, KeyError) as error:
        raise RuntimeError("レポートの通信または読み取りに失敗しました。") from error
    finally:
        connection.close()


def virustotal_score(host, api_key):
    path = f"/api/v3/domains/{host}"
    report = virustotal_get(path, api_key)
    if report is None:
        return ("レポート未登録",)
    try:
        attributes = report["data"]["attributes"]
        if not isinstance(attributes, dict):
            raise TypeError("invalid domain attributes")
    except (KeyError, TypeError) as error:
        raise RuntimeError("レポートを読み取れませんでした。") from error

    stats = attributes.get("last_analysis_stats")
    stats = stats if isinstance(stats, dict) else {}
    results = []
    for key, label in (
        ("malicious", "悪性"),
        ("suspicious", "要注意"),
        ("harmless", "無害"),
        ("undetected", "未検出"),
        ("timeout", "タイムアウト"),
    ):
        count = stats.get(key)
        if type(count) is int and count >= 0:
            results.append(f"{label} {count}")
    timestamp = attributes.get("last_analysis_date")
    try:
        analysed = datetime.fromtimestamp(timestamp, timezone.utc).strftime(
            "%Y-%m-%d %H:%M UTC"
        )
    except (TypeError, ValueError, OverflowError, OSError):
        analysed = "不明"
    reputation = attributes.get("reputation")
    score = f"{reputation:+d}" if type(reputation) is int else "不明"
    votes = attributes.get("total_votes")
    votes = votes if isinstance(votes, dict) else {}
    counts = [
        f"{label} {value if type(value) is int and value >= 0 else '不明'}"
        for label, value in (
            ("悪性票", votes.get("malicious")),
            ("無害票", votes.get("harmless")),
        )
    ]
    query = urlencode({"limit": COMMENT_LIMIT, "relationships": "author"})
    try:
        comments = virustotal_get(f"{path}/comments?{query}", api_key)
        summary = comment_summary(comments, api_key)
    except RuntimeError as error:
        summary = f"公開コメントを取得できませんでした。{error}"
    return (
        "検査内訳  " + (" / ".join(results) if results else "報告なし"),
        f"コミュニティ評価 {score} / 最終検査 {analysed}",
        "コミュニティ投票  " + " / ".join(counts),
        summary,
    )


def comment_summary(payload, api_key):
    if payload is None or not isinstance(comments := payload.get("data"), list):
        return "公開コメントの件数は不明"
    matches = 0
    authors = set()
    unknown_authors = 0
    author_budget = AUTHOR_LOOKUP_LIMIT
    for comment in comments:
        try:
            body = comment["attributes"]["text"]
        except (KeyError, TypeError):
            return "公開コメントの件数は不明"
        if not isinstance(body, str):
            return "公開コメントの件数は不明"
        body = re.sub(r"https?://\S+", "", body, flags=re.IGNORECASE)
        if not SCAM_TERMS.search(body):
            continue
        matches += 1
        try:
            author = comment["relationships"]["author"]["data"]["id"]
        except (KeyError, TypeError):
            author = None
        comment_id = comment.get("id")
        if not author and author_budget and isinstance(comment_id, str) and comment_id:
            author_budget -= 1
            path = f"/api/v3/comments/{quote(comment_id, safe='')}/relationships/author"
            try:
                result = virustotal_get(path, api_key)
                author = result["data"]["id"] if result else None
            except RuntimeError:
                author_budget = 0
            except (KeyError, TypeError):
                pass
        if isinstance(author, str) and author:
            authors.add(author)
        else:
            unknown_authors += 1
    links = payload.get("links") or {}
    scope = "（続きあり）" if isinstance(links, dict) and links.get("next") else ""
    summary = f"詐欺関連語への言及  {matches} / {len(comments)} コメント{scope}"
    if matches:
        summary += f" / 確認できた投稿アカウント {len(authors)}"
    if unknown_authors:
        summary += f" / 投稿者不明 {unknown_authors} コメント"
    return summary


def review(candidates, *, for_publish=True):
    selected = set()
    scores = {}
    report_links = set()
    api_key = os.environ.get("VIRUSTOTAL_API_KEY", "").strip()
    notice = ""
    page = 0
    total_pages = (len(candidates) + PAGE_SIZE - 1) // PAGE_SIZE
    while True:
        start = page * PAGE_SIZE
        end = min(start + PAGE_SIZE, len(candidates))
        page_title = f"[{page + 1}/{total_pages} ページ]"
        if for_publish:
            page_title += f" 選択済み {len(selected)} 件"
        print(f"\n{page_title}", file=sys.stderr)
        for index in range(start, end):
            show_candidate(
                candidates[index],
                index + 1,
                selected=(index in selected) if for_publish else None,
                output=sys.stderr,
            )
            if index in report_links:
                host = candidates[index].host
                for line in scores.get(host, ()):
                    print(f"      VirusTotal  {line}", file=sys.stderr)
                print(
                    f"      VirusTotal 公開レポート  https://{VIRUSTOTAL_HOST}/gui/domain/{host}",
                    file=sys.stderr,
                )
                query = urlencode({"q": f'"{host}" (scam OR 詐欺 OR フィッシング)'})
                print(
                    f"      Web の評判を検索  https://www.google.com/search?{query}",
                    file=sys.stderr,
                )
        if notice:
            print(notice, file=sys.stderr)
            notice = ""
        commands = "v 番号 Web評価 / Enter 次へ / b 前へ / q 終了"
        if for_publish:
            commands += " / 番号 選択・解除 / f 選択確認"
        print(commands, file=sys.stderr)
        action = input().strip().lower()
        if match := re.fullmatch(r"v\s+([0-9]{1,9})", action):
            index = int(match[1]) - 1
            if not start <= index < end:
                notice = "表示中の番号を入力してください。"
                continue
            host = candidates[index].host
            report_links.add(index)
            if not api_key:
                notice = "VIRUSTOTAL_API_KEY が未設定です。表示した Web レポートで確認できます。"
            elif host not in scores:
                try:
                    scores[host] = virustotal_score(host, api_key)
                except RuntimeError as error:
                    notice = f"VirusTotal  {error}"
            continue
        if action == "q":
            return []
        if action == "f" and for_publish:
            break
        if action == "b":
            page = max(0, page - 1)
        elif not action:
            page = min(total_pages - 1, page + 1)
        elif for_publish:
            numbers = action.split()
            if not all(number.isascii() and number.isdecimal() for number in numbers):
                print("表示中の番号を入力してください。", file=sys.stderr)
                continue
            indices = {int(number) - 1 for number in numbers}
            if not all(start <= index < end for index in indices):
                print("表示中の番号を入力してください。", file=sys.stderr)
                continue
            selected.symmetric_difference_update(indices)
        else:
            notice = "Web 評価を表示するには v に続けて番号を入力してください。"
    approved = [candidates[index] for index in sorted(selected)]
    if not approved:
        return []
    print(f"\n追記するルール {len(approved)} 件", file=sys.stderr)
    for item in approved:
        print(f"  {item.target}  ||{item.host}^", file=sys.stderr)
    print("上記を追記して build → commit → push しますか？ [y/N]", file=sys.stderr)
    return approved if input().strip().lower() == "y" else []


def additions_for(candidates):
    additions = defaultdict(list)
    for item in candidates:
        additions[item.added_in[0]].append(item.host)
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
        description="最近のホスト候補の根拠と影響範囲を確認して選びます。",
        epilog="例  ./update-hosts.py --category gambling --publish",
    )
    parser.add_argument("--days", type=int, default=7, help="比較する日数（既定 7）")
    parser.add_argument("--category", choices=CATEGORIES, help="確認するカテゴリ")
    parser.add_argument("--match", metavar="TEXT", help="ホスト名を部分一致で絞る")
    parser.add_argument(
        "--focus",
        choices=("broad", "annotated", "multiple"),
        help="子ホストあり・注記あり・複数カテゴリの候補に絞る",
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--tsv", action="store_true", help="絞り込んだ全候補を TSV で表示"
    )
    mode.add_argument(
        "--review", action="store_true", help="対話で根拠や Web 評価を確認"
    )
    mode.add_argument(
        "--publish",
        action="store_true",
        help="レビューで選んだ候補を追記・ビルド・コミット・push",
    )
    parser.add_argument("--remote", default="origin", help="push 先（既定 origin）")
    args = parser.parse_args()
    if not 1 <= args.days <= 365:
        parser.error("--days は 1 から 365 の範囲で指定してください。")
    interactive = args.review or args.publish
    if interactive and not sys.stdin.isatty():
        parser.error("--review / --publish は対話端末から実行してください。")

    try:
        cutoff = datetime.now(timezone.utc) - timedelta(days=args.days)
        latest = revision()
        before = revision(cutoff)
        expected_head = (
            git("rev-parse", "HEAD", capture=True).strip() if args.publish else None
        )
        candidates = classify(before, latest)
        if args.category:
            candidates = [
                item for item in candidates if item.target == f"{args.category}.txt"
            ]
        if args.match:
            candidates = [
                item for item in candidates if args.match.lower() in item.host
            ]
        if args.focus == "broad":
            candidates = [
                item
                for item in candidates
                if item.existing_children or item.candidate_children
            ]
        elif args.focus == "annotated":
            candidates = [item for item in candidates if item.notes]
        elif args.focus == "multiple":
            candidates = [item for item in candidates if item.category_conflict]
        if args.tsv:
            for item in candidates:
                print(
                    f"{item.target}\t{item.host}\t{source_url(item.added_in[0], latest)}"
                )
        else:
            show_overview(candidates, args.days, latest, preview=not interactive)
        if interactive and candidates:
            approved = review(candidates, for_publish=args.publish)
            if approved:
                publish(additions_for(approved), latest, args.remote, expected_head)
            elif args.publish:
                print("追記を中止しました。", file=sys.stderr)
    except (EOFError, KeyboardInterrupt):
        print("\n処理を中止しました。", file=sys.stderr)
        return 130
    except (RuntimeError, OSError, ValueError, subprocess.CalledProcessError) as error:
        print(f"エラー  {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
