# glayguard-filters

AdGuard Home 向けの個人用 DNS フィルタリストです。

[alexsannikov/adguardhome-filters](https://github.com/alexsannikov/adguardhome-filters) をベースに、個人的に追加したルールや新しいカテゴリを加えています。

## フィルタ一覧

| ファイル | 内容 |
|---|---|
| `admalware.txt` | 広告・マルウェア |
| `coinminer.txt` | 仮想通貨マイニング（追加カテゴリ） |
| `adregex.txt` | 正規表現による広告・トラッキングのブロック |
| `fakenews.txt` | フェイクニュース |
| `games.txt` | ゲームキー販売サイト・価格比較サイト（追加カテゴリ） |
| `gambling.txt` | ギャンブル |
| `phishing.txt` | IP ロガー・フィッシング・偽装ドメイン（追加カテゴリ） |
| `porn.txt` | アダルト |
| `shock.txt` | ショッキングな内容のサイト（追加カテゴリ） |
| `social.txt` | SNS |
| `telemetry.txt` | OS・アプリのテレメトリ（追加カテゴリ） |
| `all-filters.txt` | 上記すべてを結合・重複除去したもの（`build.sh` で生成） |

使いたいリストの URL を、AdGuard Home の「フィルタ」→「DNS ブロックリスト」に追加してください。

各リストは GitHub Pages（`master` ブランチのルート）で配信しています。

```
https://<owner>.github.io/glayguard-filters/all-filters.txt
https://<owner>.github.io/glayguard-filters/games.txt
...
```

## 結合リストの生成

```sh
./build.sh            # all-filters.txt を生成（ルールに変化がなければ更新しない）
./build.sh -o out.txt # 出力先を指定
./publish.sh          # 生成 → 差分があればコミット → push
```

リポジトリ直下の `*.txt` をすべて結合し、コメント行と重複ルールを取り除きます。カテゴリを追加・更新したら、再生成してください。

## 最近追加されたホストをレビューする

Linux・macOS・WSL など、Python 3.9 以降、Bash、Git 2.31 以降が使える環境で実行してください。

```sh
./update-hosts.py                                  # カテゴリ別の件数と要確認候補を表示
./update-hosts.py --focus broad                     # 子ホストに影響する候補を確認
./update-hosts.py --review                          # Web 評価を対話で確認
./update-hosts.py --category admalware --publish    # 広告・マルウェアを対話で選んで公開
./update-hosts.py --days 3 --tsv                    # 全候補をタブ区切りで出力
```

公開 DNS リストの現在と指定日数前（既定7日）のスナップショットを比較します。Ads・Malware は `admalware.txt`、Adult は `porn.txt`、Gambling は `gambling.txt`、Shock は `shock.txt` の候補になります。掲載カテゴリ、上流の注記、同じルールでブロックされる既存の子ホスト名や子候補の件数を確認できます。分類の根拠は上流リストの掲載情報です。 [ShadowWhisperer/BlockLists（Unlicense）](https://github.com/ShadowWhisperer/BlockLists)

通常は、複数カテゴリに掲載される候補、子ホストに影響する候補、注記付きの候補を優先し、カテゴリごとに最大3件を表示します。`--category` や `--match` で絞り込み、`--focus` で影響範囲（`broad`）、注記（`annotated`）、複数カテゴリ（`multiple`）に着目できます。`||example.com^` のようなルールは子ホストにも適用されるため、既存の子ルールがある場合、親の採用で対象が広がります。

既存の単純なブロックルールでカバー済みのホストや、単純な許可ルール（`@@||example.com^`）と競合する候補は除外します。追記候補から外したいホストは、カテゴリファイルに `# update-hosts-ignore: example.com` と記録できます。

`--publish` は候補を10件ずつ表示します。番号を入力して選択・解除し、Enter で次へ、`b` で前へ、`f` で選択内容の確認に進みます。`q` で中止できます。最後に `y` と入力すると、選んだホストを追記し、ビルド、コミット、push まで実行します。

`--review` と `--publish` の候補画面で `v 1` のように入力すると、指定した候補の VirusTotal レポートを参照できます。環境変数 `VIRUSTOTAL_API_KEY` が設定されていれば、悪性・要注意・未検出などの検査内訳、コミュニティ評価（投票に基づくスコア）、最終検査日時を端末に表示します。キーが未設定の場合は、ブラウザ用のレポート URL を表示します。VirusTotal への API 照会は、指定した候補だけが対象です。照会したドメインは VirusTotal の公開データに含まれる場合があります。値は脅威レピュテーションの判断材料として使い、採用するかどうかは画面で選びます。 [VirusTotal のドメインレポート](https://docs.virustotal.com/reference/domain-info)

同じ照会で、悪性票・無害票の実数と、取得した公開コメント最大10件のうち「詐欺」「scam」「phishing」などに言及した件数を表示します。判明した投稿アカウントは重複を除き、投稿者不明のコメントは別に数えます。API の利用上限を考慮してコメントの追加取得は行わず、投稿者の追加照会は候補ごとに最大2件です。言及の集計には否定や引用も含まれます。出典リンクから本文と、同じドメインを対象にした Web 検索を確認できます。 [VirusTotal の公開コメント API](https://docs.virustotal.com/reference/domains-comments-get)

公開時は追跡済みファイルに変更がなく、現在のブランチが公開先（既定は `origin`、`--remote` で指定可）の同名ブランチと一致している必要があります。ビルド成功後にカテゴリと `all-filters.txt` を同じコミットにまとめます。コミット後に push が失敗した場合は、原因を解消して `git push <remote> HEAD:<branch>` を再実行してください。

## ベースからの変更点

- 個人的に必要なルールを各カテゴリに追加
- 新しいカテゴリとして `telemetry.txt`・`games.txt`・`coinminer.txt`・`phishing.txt`・`shock.txt` を追加
- [6unsatiable/HOSTS-File-List](https://github.com/6unsatiable/HOSTS-File-List) の一部リストを AdGuard 形式に変換して取り込み（DNS では効かないパス指定ルールや、通常の利用を止めてしまうドメインは除外）
- ベースにあった `user-defined.txt` は廃止し、中身を各カテゴリに振り分け

## 注意

- 正当なドメインがブロックされた場合は、AdGuard Home の管理画面から個別に許可してください。
- `adregex.txt` の正規表現ルールは誤検知が起きやすいので、有効にしたらクエリログを確認してください。
- ルールの元データの著作権は、それぞれの提供元にあります。

## クレジット

- [alexsannikov/adguardhome-filters](https://github.com/alexsannikov/adguardhome-filters)：このリポジトリのベース
- [StevenBlack/hosts](https://github.com/StevenBlack/hosts)
- [Schakal's HOSTS file](https://schakal.ru/hosts/alive_hosts.txt)
- [mmotti](https://github.com/mmotti)：正規表現フィルタ
- [6unsatiable/HOSTS-File-List](https://github.com/6unsatiable/HOSTS-File-List)：coinminer / phishing / shock ほか

## ライセンス

[LICENSE](LICENSE) を参照してください。
