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

## 最近追加されたホストを取り込む

Linux・macOS・WSL など、Python 3.9 以降、Bash、Git 2.31 以降が使える環境で実行してください。

```sh
./update-hosts.py                # 直近7日間の候補を確認
./update-hosts.py --days 3       # 直近3日間の候補を確認
./update-hosts.py --publish      # 追記 → ビルド → コミット → push
```

公開 DNS リストの現在と指定日数前のスナップショットを比較し、その期間に上流リストへ追加され、現在も掲載されているホストを探します。候補自体への接続は行わず、元リストのカテゴリに従って Ads・Malware を `admalware.txt`、Adult を `porn.txt`、Gambling を `gambling.txt`、Shock を `shock.txt` に振り分けます。結果は「ファイル名・ホスト名・出典」のタブ区切りです。 [ShadowWhisperer/BlockLists（Unlicense）](https://github.com/ShadowWhisperer/BlockLists)

既存の単純なブロックルール（`||example.com^`）でカバー済みのホストや、単純な許可ルール（`@@||example.com^`）と競合する候補は除外します。追記候補から外したいホストは、カテゴリファイルに `# update-hosts-ignore: example.com` と記録できます。

`--publish` は、追跡済みファイルに変更がなく、現在のブランチが公開先（既定は `origin`、`--remote` で指定可）の同名ブランチと一致している場合に実行できます。ビルド成功後にカテゴリと `all-filters.txt` を同じコミットにまとめます。候補が0件の場合はそのまま終了します。コミット後に push が失敗した場合は、原因を解消して `git push <remote> HEAD:<branch>` を再実行してください。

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
