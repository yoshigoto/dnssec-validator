# DNSSEC委任状態検証ツール

ドメインの DNSSEC 委任状態を確認する Web アプリケーションです。親ゾーンの DS と子ゾーンの DNSKEY・RRSIG を取得して検証し、委任関係の整合性を診断します。

## 公開 URL

<https://www.on-link.jp/dnssec-validator/>

画面右上の **English** から英語表示に切り替えられます。英語表示は `?lang=en` で開き、ドメイン名とレコード種別の指定は言語を切り替えても引き継がれます。サーバーが返す詳細な診断ログは、日本語で表示される場合があります。

## 主な機能

- ルートから委任をたどり、対象ドメインのゾーン頂点と権威サーバーを探索
- 親ゾーンの DS と子ゾーンの DNSKEY・RRSIG を検証
- A、AAAA、CNAME、MX、NS、TXT、CAA、SRV のいずれかを選び、対象レコードの署名または NSEC / NSEC3 による不在証明を検証
- 入力した名前が DNAME の配下にある場合は、DNAME を持つゾーンの信頼の連鎖と DNAME RRset の署名を検証し、書き換え後の名前を表示
- 入力した名前が CNAME の場合は、CNAME を持つゾーンの信頼の連鎖と CNAME RRset の署名を検証し、参照先の名前を表示
- 親・子の権威サーバー間で NS、DS、DNSKEY の応答を比較
- CDS / CDNSKEY の提案と親の DS の差分を表示（親への変更や提案の署名検証は行いません）
- 検証結果を図示し、RRSIG の有効期限を日本時間で表示（期限まで7日以内の場合は警告）

## 使い方

1. 公開 URL を開き、検証するドメイン名（例: `example.com`）を入力します。URL を入力した場合はホスト名を使います。
2. 検証するレコード種別を選び、**検証スタート**を押します。
3. 判定結果と DS、DNSKEY、RRSIG の検証状況を確認します。

入力したドメイン名はブラウザーの `localStorage` に保存され、次回の表示時に復元されます。URL の `domain` と `recordType` クエリーパラメーターでも初期値を指定できます。`recordType` に指定できる値は `A`、`AAAA`、`CNAME`、`MX`、`NS`、`TXT`、`CAA`、`SRV` です。

例:

```text
https://www.on-link.jp/dnssec-validator/?domain=example.com&recordType=AAAA
```

## ローカルでの起動

### 動作環境

- Node.js 22.22.2 以降のサポート対象系列（22.x は 22.22.2 以上、24.x は 24.15.0 以上、26.x 以降。`.nvmrc` は現行 LTS の 26 を指定）
- 外部の権威 DNS サーバーへ UDP/TCP 53 番ポートで接続できるネットワーク

### 起動方法

リポジトリのルートで実行します。`nvm` を使う場合は `.nvmrc` に指定された Node.js を利用してください。

```bash
nvm install
nvm use
npm ci
npm start
```

起動後、次の URL を開きます。

<http://localhost:3002/>

サーバーは `127.0.0.1:3002` で待ち受けます。ポート番号は環境変数 `PORT` で変更できます (例: `PORT=3012 npm start`)。リバースプロキシを使う場合は、同じホストの loopback に転送します。たとえば nginx では次のように設定できます。

```nginx
location / {
  proxy_pass http://127.0.0.1:3002;
  proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
}
```

この設定では Node.js のポートは外部に公開されませんが、同じホスト上のプロセスからは接続できます。アプリは既定で loopback のプロキシを信頼し、`X-Forwarded-For` から取得したクライアント IP アドレスをレート制限に使います。プロキシが別のアドレスにある場合は、環境変数 `DNSSEC_VALIDATOR_TRUST_PROXY` に Express の `trust proxy` 形式（例: `loopback, 10.0.0.5`）で指定してください。信頼できない送信元を指定すると、IP アドレスを偽装されるおそれがあります。

### FreeBSD (rc.d)

FreeBSD 向けの rc.d スクリプトを `FreeBSD/rc.d/dnssec_validator` に用意しています。アプリケーションを `/usr/local/www/dnssec-validator` に配置し、スクリプトを `/usr/local/etc/rc.d/` にコピーして有効にします。

```sh
cp FreeBSD/rc.d/dnssec_validator /usr/local/etc/rc.d/
chmod 555 /usr/local/etc/rc.d/dnssec_validator
sysrc dnssec_validator_enable=YES
service dnssec_validator start
```

ポート番号などの環境変数は、`/etc/rc.conf` の `dnssec_validator_env` に空白区切りで指定します。rc.subr が、指定した環境変数を設定してから起動します。

```sh
sysrc dnssec_validator_env="PORT=3002"
service dnssec_validator restart
```

| rc.conf の変数 | 既定値 | 内容 |
| --- | --- | --- |
| `dnssec_validator_env` | (なし) | 起動時に設定する環境変数 (`PORT`, `DNSSEC_VALIDATOR_TRUST_PROXY`) |
| `dnssec_validator_chdir` | `/usr/local/www/dnssec-validator` | アプリケーションのディレクトリ |
| `dnssec_validator_node` | `/usr/local/bin/node` | Node.js の実行ファイル |
| `dnssec_validator_script` | `dnssec-validator.js` | 起動するスクリプト |
| `dnssec_validator_log` | `/var/log/dnssec_validator.log` | ログファイル |
| `dnssec_validator_pidfile` | `/var/run/dnssec_validator.pid` | PID ファイル |

### テスト

通常のテストは外部 DNS に接続せず、DNSSEC の署名・不在証明、ゾーン探索、API、画面表示、入力・負荷制限などを確認します。実際の DNS パケット処理を確認する結合テストも、ループバック上の模擬 DNS サーバーを使って実行します。

```bash
npm test
```

署名検証テストでは、対応する全アルゴリズムと8種類のレコードを対象に、RRset の順序や TTL の違いを許容すること、データや署名の改ざんを拒否することを確認します。API を通した信頼の連鎖や、NSEC / NSEC3 による NODATA・NXDOMAIN の証明もテストします。

通常の ML-DSA-44 (algorithm 18) は固定ベクトルを使い、署名を再生成せずに検証します。このベクトルはプロジェクト内で作成したもので、公式の適合性ベクトルではなく、実際の権威サーバーとの相互運用を保証するものでもありません。MTL-ML-DSA-44 (algorithm 19) は [draft-07](https://datatracker.ietf.org/doc/draft-kaizer-dnsop-ml-dsa-mtl-dnssec/07/) に従い、cSHAKE128 の Merkle 認証パスと署名済みラダーを検証します。認証パスは対象 rung の左端を基準とし、binary rung strategy 以外の完全二分木にも対応します。秘密鍵は含まず、通常のテストに外部通信は不要です。

画面テストは jsdom で HTML とクライアントスクリプトを読み込み、DOM の構造や API 応答に応じた表示を確認します。実ブラウザーでのレイアウト、レスポンシブ表示、CSS・CSP の適用を検証する E2E テストではありません。

画面側のテストだけを実行する場合:

```bash
node --test test/client.test.js
```

VS Code で WSL を使う場合は、WSL 側でこのフォルダーを開くと、統合ターミナルや起動・テスト設定を同じ環境で実行できます。

単体・API テストは `test/dnssec-validator.test.js`、DNS パケット処理を含む結合テストは `test/resolver-integration.test.js` にあります。結合テストはループバック上の模擬 DNS サーバーを使うため、外部 DNS や特権ポートは不要です。どちらも `npm test` に含まれます。

結合テストだけを実行する場合:

```bash
node --test test/resolver-integration.test.js
```

公開 DNS を使った検証はネットワークや権威サーバーの状態に左右されます。必要に応じてアプリを起動し、画面または API から確認してください。

公開されている dnssec-check.jp のテスト用ドメインを一括検証する場合は、アプリを起動してから次を実行します。このスクリプトは掲載ページの取得と実際の DNS 問い合わせを行うため、インターネット接続が必要です。

```bash
python3 test/validate_all_domains.py --url http://localhost:3002
```

掲載ページからドメイン一覧を取得できない場合は、スクリプト内の一覧を使います。検証結果が想定と一致しない場合、スクリプトは終了コード `1` を返します。HTTP 経由で実行する場合は、連続リクエストに対して API のレート制限が適用されます。HTTP 429 の場合は `Retry-After` に従って待機し、既定では最大3回再試行します。`--rate-limit-retries` で回数を変更でき、`0` で再試行を無効にできます。`--url` を省略するとドメインごとに独立した Node.js プロセスを起動するため、プロセス間でレート制限は共有されません。

このスクリプトの待機・再試行ロジックを外部通信なしでテストするには、次を実行します。

```bash
python3 -m unittest discover -s test -p 'test_validate_all_domains.py'
```

## API

画面は次の API を呼び出して検証します。

### `POST /api/validate`

リクエスト:

```http
Content-Type: application/json
```

```json
{
  "domain": "example.com",
  "recordType": "AAAA"
}
```

`recordType` は省略できます。省略時は `A` を検証します。指定する場合は `A`、`AAAA`、`CNAME`、`MX`、`NS`、`TXT`、`CAA`、`SRV` のいずれかを指定してください。

検証結果のレスポンス例です（`diagram` は省略しています）。入力が有効であれば、DNSSEC の判定が `secure` 以外の場合も HTTP `200` を返します。結果の状態は `status` で確認してください。

```json
{
  "success": true,
  "status": "secure",
  "statusLabel": "Secure（検証成功）",
  "nextChecks": ["追加確認は不要です。"],
  "logs": []
}
```

検証結果には、状態を示す `status`、画面表示用の `statusLabel`、次に確認する項目の `nextChecks`、診断ログの `logs`、詳細な検証データの `diagram` が含まれます。`status` は次のいずれかです。

- `secure`: DS から対象レコードまでの信頼の連鎖と、署名または不在証明を検証できた状態です。`success` は `true` です。
- `insecure`: 親側の NSEC / NSEC3 不在証明を検証し、DS のない未署名委任と確認できた状態です。DNSSEC 検証の成功ではないため、`success` は `false` です。
- `bogus`: DS と子の鍵が一致しない、または署名・不在証明に不整合がある状態です。
- `indeterminate`: タイムアウトや、必要な応答・不在証明の不足などにより判定できない状態です。

`success` は `secure` の場合のみ `true` です。親 DS と子 DNSKEY の一致だけでなく、対象レコードの署名または不在証明まで検証した結果を表します。

`diagram.authorityChecks` には、親側の NS / DS と子側の NS / DNSKEY について、権威サーバー間の応答比較が含まれます。問い合わせに失敗したサーバーは、RRset の差分とは分けて記録します。`diagram.dsProposal` には、親の DS と子の CDS / CDNSKEY から算出した提案との差分が含まれます。各提案の状態は `match`、`different`、`unverified`、`delete`、`absent`、`invalid`、`error` のいずれかです。親DSが取得できない場合も子側の提案整合性は診断し、親DSとの差分だけを `unverified` と表示します。削除要求と他レコードの混在は `invalid` です。提案を取得できない場合は `null` になることがあります。

### `DNSSEC_VALIDATOR_VALIDATING_RESOLVER` の有無による違い

この環境変数で変わるのは、権威サーバー間の比較で**問い合わせ先アドレスを集める方法**です。DS / DNSKEY / 署名の検証と `status` の判定、下記の CDS / CDNSKEY の照合ルールは変わりません。

| 診断 | 設定あり | 未設定 |
|------|----------|--------|
| 子の1サーバーの CDS / CDNSKEY と親 DS の比較（`diagram.dsProposal.cds` / `cdnskey`） | 実施 | 同じ |
| 親・子の NS / DS / DNSKEY のサーバー間比較（`diagram.authorityChecks`） | glue と、リゾルバーで解決した NS の A / AAAA に問い合わせ。解決に失敗した NS は自己解決した1アドレスも追加し、一致は確定しない | glue と、NS ごとに自己解決した1アドレスに問い合わせ。差分は表示するが、一致は確定しない |
| 子の複数サーバー間の CDS / CDNSKEY 比較（`diagram.dsProposal.consistency`） | glue と、リゾルバーで解決した NS の A / AAAA に問い合わせ | glue のみに問い合わせ。不一致は検出するが、一致は確定しない（`incomplete`） |

glue は親の追加セクションにある NS アドレスです。

設定値には、DNSSEC 検証を行うローカル再帰リゾルバーのループバックアドレス（`127.0.0.1:53`、`::1`、`[::1]:53` など）を指定します。リゾルバーの DNSSEC 検証設定は管理者が保証してください。設定していても、名前解決・問い合わせの失敗や探索上限への到達がある場合は一致を確定しません。リゾルバーへの解決要求は権威 DNS 向けの送信予算とは別で、1検証中は同じ NS の解決結果を共有します。

これらの比較は、提案レコードや委任情報の署名、完全な信頼の連鎖を検証するものではありません。

### CDS / CDNSKEY の照合ルール（環境変数の有無に共通）

CDS と CDNSKEY は SHA-256 の DS に変換して照合し、示す鍵が異なる場合は、1サーバーの診断では注意を表示し、サーバー間の比較では不一致とします。整合性判定では IANA の DS Digest Algorithms レジストリの `Implement for DNSSEC Delegation` が `MUST` の種別のみを対象とします（現在は SHA-256、変更時は実装の更新が必要です）。その他の CDS は親 DS との差分表示には含め、サーバー間の比較では整合性判定から除外した種別を表示します。

親 DS との差分表示で CDNSKEY から DS 候補を算出するときは SHA-256 を使い、親 DS に SHA-384 がある場合は SHA-384 も比較します。SHA-1 は RFC 9904 で新しい委任 DS への使用が禁止されているため候補に含めません。公開された CDS は内容を変更せず比較し、SHA-1 が含まれる場合は注意を表示します。

### エラーと制限

入力不備は HTTP `400`、レート制限超過または同じクライアントからの同時検証数超過は `429`、サーバー全体の同時実行数超過は `503`、予期しないサーバーエラーは `500` です。`429` と `503` には `Retry-After` ヘッダーが付きます。`500` の詳細はレスポンスに含めず、サーバーログに記録します。検証が25秒を超えるとタイムアウト結果を返し、それ以降の DNS 問い合わせを中断します。

1 回の検証につき、ローカルリゾルバー以外への DNS メッセージの送信は最大 1000 回です。ゾーン探索、権威サーバー比較、DS / DNSKEY / 署名対象レコード取得、入れ子の NS 自己解決で `dns-self-resolver` の同じ `queryBudget` を共有し、EDNS / 0x20 再送と TCP フォールバックも数えます。キャッシュ利用と同一検証内で合流した問い合わせの重複は数えません。1001 回目の送信は拒否し、API は HTTP `200` で `success: false`、`error: 'QUERY_LIMIT_EXCEEDED'`、`queryLimitExceeded: true`、`status: 'indeterminate'` を返して、不完全な検証を Secure / Insecure / Bogus と判定しません。バイト数や OS による TCP 再送を制限するものではなく、既存の25秒・同時実行数・探索量・暗号処理量の制限は維持します。

## 検証方式

アプリケーションは依存先の `dns-self-resolver` を Git タグ `v1.11.0` に固定し、OS のフルサービスリゾルバーに頼らず、ルートサーバーから委任をたどってネームサーバー名を解決します。UDP は応答がなければ 1 秒後と 3 秒後に再送します（1 問い合わせの上限は 5 秒）。NXDOMAIN 応答や非公開アドレスのみの最終回答も TTL 内は再問い合わせを抑制します。DNSSEC レコードの取得時は DO ビットを設定し、UDP 応答が切り詰められた場合は TCP に切り替えます。

`getZoneApex` 本体はアプリに残し、referral の名前関係の判定と NS アドレス候補の生成だけ共通 API を利用します。問い合わせ名の祖先または同一で、現在のゾーンより下位の委任を採用する既定の `isValidReferral` を選びます。候補は `strict` と `addressTypes: ['A', 'AAAA']` で作り、in-domain A を NS 順で優先し、ルート例外の A は ADDITIONAL 順で選びます。A の glue がない場合は同じ順序で AAAA の glue を使い、glue がなければ最初の NS 名を自己解決する1候補選択です。ネームサーバー名の自己解決は IPv4 を優先し、A レコードがない場合は IPv6 アドレスを使うため、IPv6 のみのネームサーバーも検証できます（検証サーバー自体に IPv6 の到達性が必要です）。SOA の採用条件、親子同居、referral の繰り返し時の扱い、親 DS 検証の続行方針は変更していません。

委任先の権威 SOA を取得できない場合も、探索中に得た委任点と親サーバーを使って、親側の DS と不在証明の検証を試みます。同じ委任点への referral が繰り返された場合は探索を中断します。子側の権威 SOA を取得できない場合、子側の権威サーバー比較と CDS / CDNSKEY の取得は省略します。

`diagram.parent.dsAbsenceProof` では、`invalid` が不在証明の不整合、`signaturesVerified` が対象レコードの署名検証、`verified` が DS 不在証明全体の検証結果を表します。不整合な範囲は署名が有効でも `verified: false` です。証明・署名・親 DNSKEY の不足や問い合わせ失敗は `bogus` ではなく `indeterminate` と判定します。

署名検証では、次の DNSSEC アルゴリズムに対応しています。

- RSA: RSASHA1、RSASHA1-NSEC3-SHA1、RSASHA256、RSASHA512
- ECDSA: ECDSAP256SHA256、ECDSAP384SHA384
- EdDSA: ED25519、ED448
- ML-DSA: ML-DSA-44、MTL-ML-DSA-44 (algorithm 19)

RFC 9904 では RSASHA1、RSASHA1-NSEC3-SHA1、RSASHA512 は署名用途で非推奨ですが、検証用途では推奨され、検証実装は必須です。そのため本ツールはこれらの署名を引き続き検証し、画面では署名利用と検証利用の推奨を分けて表示します。

ネームサーバーの IP アドレスは `dns-self-resolver` の TTL 付きプロセス内キャッシュに保存されます。DNS 応答キャッシュとレート制限の記録は、期限切れのものを定期的に削除します。DNS 応答キャッシュのエントリ数の上限（20,000 件）は `dns-self-resolver` の `createDnsResponseCache` で指定しています。API のレート制限は接続元 IP アドレスあたり1分60回で、IPv6 は `/64` 単位で集計します。カウントは最初のリクエストから60秒後にリセットされます。リバースプロキシ経由では、プロキシが付与した `X-Forwarded-For` の IP アドレスを使います。

### 攻撃への対策

検証対象ドメインの権威サーバーは、信頼できない応答を返す可能性があります。そのため、次の対策を行っています。

- DS は親ゾーンの権威サーバーだけから取得し、子ゾーンの権威サーバーには問い合わせません。DS の RRSIG の署名者は親ゾーン（対象ゾーンより上位のゾーン）である必要があります。DNSKEY・対象レコード・不在証明の RRSIG の署名者は、ゾーン頂点と一致する必要があります。
- Zone Key ビットがない DNSKEY と REVOKE ビットが立っている DNSKEY は、署名検証に使いません。
- ゾーン頂点の探索では、問い合わせ名の上位ではない SOA の所有者名を採用しません。また、問い合わせ名と無関係な委任（referral）は辿りません。
- 問い合わせ先がプライベート、ループバック、リンクローカル、CGNAT、ドキュメント用、マルチキャストなどの内部・特殊用途アドレスの場合、DNS 問い合わせを送信しません（DNS 経由の SSRF 対策）。
- 宛先判定は `dns-self-resolver` の `isPublicDnsServerAddress` を選択し、委任チェッカーと共通化しています。IPv6 は `2000::/3` 内に限定し、Teredo、ベンチマーク、ORCHID / ORCHIDv2、文書用、6to4 の範囲と `%` 付きアドレスを拒否します。従来の除外リスト方式より許可範囲を狭めています。入れ子の NS 名前解決と TCP 再試行にも同じ制限を適用します。
- RFC 9276 に従い、反復回数が150を超える NSEC3 は不在証明に使いません。1回の解析で計算する NSEC3 ハッシュの数にも上限を設けています。
- KeyTrap などの CPU 枯渇攻撃に備え、処理件数に上限を設けています。DNSKEY / CDNSKEY RRset は32件、DS / CDS RRset は16件、1つの RRset で検証する RRSIG は8件、NSEC / NSEC3 は32件、NS 名は1ゾーンあたり16件までです。RSA 鍵は4096ビットまでで、公開指数の長さにも上限があります。MTL の認証パスは64段、応答内で共有する署名済みラダー候補は32件までです。

この検証は、親ゾーンの DNSKEY を DS の署名検証に使いますが、その DNSKEY をルートのトラストアンカーまで遡って検証するものではありません。結果は「親と子の委任関係が DNSSEC として整合しているか」の診断です。経路上の攻撃者が親側の応答まで偽装する場合には、完全な検証済みリゾルバー（`delv` など）の結果と併せて確認してください。

## ファイル構成

| ファイル | 役割 |
| --- | --- |
| `dnssec-validator.js` | Express サーバー、DNS 探索、DNSSEC レコード取得・署名検証、API 実装 |
| `dnssec-validator-client.js` | 入力処理、API 呼び出し、検証結果の表示 |
| `index.html` | Web UI と検証結果の関係図の HTML / CSS |
| `package.json` | Node.js の依存パッケージ定義 |
| `package-lock.json` | 依存パッケージの固定バージョン |

## 依存パッケージ

- [Express](https://expressjs.com/): Web サーバーと API
- [dns-packet](https://github.com/mafintosh/dns-packet): DNS パケットのエンコード / デコード
- [dns-self-resolver](https://github.com/yoshigoto/dns-self-resolver): DNS 問い合わせ、ネームサーバー名の自己解決、グルー判定
- [@noble/post-quantum](https://github.com/paulmillr/noble-post-quantum): ML-DSA-44 署名の検証
- [@noble/hashes](https://github.com/paulmillr/noble-hashes): MTL の cSHAKE128 ハッシュ

## 注意事項

- DNS の応答は権威サーバーやネットワークの状態に左右されるため、タイムアウトや一時的な検証失敗が発生する場合があります。
- 入力した名前が DNAME（RFC 6672）の配下にある場合は、選択したレコード種別ではなく、署名済みの DNAME RRset を検証します。権威サーバーが返す合成 CNAME には署名が付かないため、DNAME から書き換え後の名前を算出し、応答の CNAME と一致するかを確認します。結果は `diagram.child.aRecordValidation` の `signedRecordType`（`DNAME`）と `dname`（`owner`、`target`、`synthesizedName`、`cnameMatches`）に入ります。書き換え先の名前は別のゾーンに属するため追跡しません。その名前で改めて検証してください。
- 入力した名前自体が CNAME の場合は、選択したレコード種別ではなく、署名済みの CNAME RRset を検証します（選択したレコードは参照先の名前にしか存在しないためです）。CNAME の所有者名はゾーン頂点になれないので、1 つ上の名前から CNAME を持つゾーンを特定します。結果は `diagram.child.aRecordValidation` の `signedRecordType`（`CNAME`）と `cname`（`owner`、`target`、`valid`）に入ります。参照先の名前は追跡しません。その名前で改めて検証してください。
- 問い合わせ名と異なる名前の CNAME や、問い合わせ名の上位にない DNAME が返された場合は、ゾーン頂点を特定できず検証できません。
- 検証結果はその時点で取得した DNS 応答に基づく診断結果です。DNSSEC の設定変更後はキャッシュや TTL の影響に注意してください。
- 本番環境で公開する場合は、HTTPS、プロセス監視、ログ管理、必要に応じたリバースプロキシなどを別途構成してください。