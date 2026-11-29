# AGENTS.md

このリポジトリで作業するエージェント向けのルール。作業前に必ず読むこと。

## プロジェクト概要

- 目的：vivoへのPoC報告のためdpd2605（カーネル 6.18.21 vendor ビルド）で KernelSU の LKM（KSU KO）を読み込めるようにする
- 主なディレクトリ
  - `lkm/`：KSU カーネルモジュール関連
  - `ports/dpd2605/`：dpd2605 向けの移植。まず `ports/dpd2605/README.md` を読む
- 実行環境：Windows / PowerShell。シェルコマンドは PowerShell 構文で書く（`grep` ではなく `Select-String`、`head` ではなく `Select-Object -First`）

## 次の焦点

1. 次回の実行ログで、direct `finit_module` 以降の dmesg を確認する
2. `apply_alternatives_module` のどの検査で落ちているかを特定する
3. KO の `.altinstructions` などの alternatives 関連セクションと relocation を、6.18.21 側の実装に合わせる

## 作業の進め方

- 1セッション1目的。目的を達成したら `notes.md` に結果を追記し、そこで区切る
- 新しいセッションは、まず `notes.md` を読んで現状を把握してから始める
- `notes.md` の書式
  ```
  ## YYYY-MM-DD HH:MM <目的>
  - 分かったこと
  - 変更したファイルと理由
  - 次にやること
  ```
- 推測と確認済みの事実を分けて書く（「確認済み」「推測」を明記する）
- トークン節約のため私への指示以外の作業途中は英語でOK、途中報告は最小限で
- ログ全文が不要であれば必要箇所だけ取るコマンドを出して

## 変更時のルール

- 変更前に、どのファイルのどの箇所を何のために変えるかを先に説明する
- 動いている経路（gate 除去、KO バインド、親の保持、早期 panic 解除、direct `finit_module`）は壊さない。変更する場合は理由を書く
- APK 作成時はまず .so を再コンパイルする
- APK を作り直したら、SHA-256 を `notes.md` に記録する
  ```powershell
  Get-FileHash <APKのパス> -Algorithm SHA256
  ```
- 端末への書き込みや再起動を伴う操作は、実行前にユーザーへ確認する
