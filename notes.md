## 2026-11-26 sig_enforce 静的解析 → stage_write でゼロ化

### 目的
- boot.img 静的解析で `sig_enforce` の VA を取得し、親の stage_write でゼロ化する
- `is_module_sig_enforced()=true` → `security_locked_down(LOCKDOWN_MODULE_SIGNATURE)` → hks-dfd EPERM のループを断つ

### 分かったこと（確認済み）

**sig_enforce の VA** (boot.img 逆アセンブルで確定):
- `is_module_sig_enforced` は file_off=0x2ec00c に存在: `BTI JC; ADRP X8, 0xffffffc082815000; LDRB W0, [X8, #932]; RET`
- `sig_enforce` static VA: `0xffffffc0828153a4` (file_off=0x28153a4)
- `sig_enforce` runtime VA: `0xffffffd0b4a153a4` (KASLR slide=0x1032200000)
- boot.img 内の値: `0x01` (true) = CONFIG_MODULE_SIG_FORCE=y で初期化済み
- 周辺バイト `...ff ff 01 00 00 00...` → 次の3バイトはゼロ → stage_write(4byte zero) は安全

**ログ確認済みの実行フロー**:
- `cap_test fd=-1 errno=9 (EBADF)` → capable(CAP_SYS_MODULE)=true ✓
- `CapEff: 000001ffffffffff` = FULLCAP ✓
- finit_module EPERM の経路: `is_module_sig_enforced()=true` → `security_locked_down(LOCKDOWN_MODULE_SIGNATURE)` → hks-dfd hook 158 EPERM

### 変更したファイル

1. **`exploit/src/K61821X_plant.c`**
   - `struct k61821x_profile` に `sig_enforce` フィールドを追加
   - DPD2605 エントリに `0xffffffc0828153a4ULL` を設定
   - `#define SIG_ENFORCE_STATIC (g_prof->sig_enforce)` マクロを追加
   - 他プロファイルは `0ULL`（スキップ）

2. **`exploit/src/plant_core.inc`**（KERNEL_61821 ブロック、kptr_restrict zero の直後）
   - `stage_write(SIG_ENFORCE_STATIC + g_slide, 0, "sig_enforce", raw, NULL)` を追加
   - sig_enforce=0 → is_module_sig_enforced()=false → module_sig_check が security_locked_down を呼ばずに return 0

### APK SHA-256
- 初回（libk61821x.so 未更新・sig_enforce 未反映）: `63ED9F975A54004A5F53182B1F37A4195628A77322A5AEB3E0DA36C962EAB5DB`
- 再ビルド（rust-kplant k61821x feature で libk61821x.so を再コンパイル済み）: `C2ADADB7E988BD643D4D47F6D2848467F4CCF5E0BE7F7847E540E95BF8EB7E31`
  - ビルドコマンド: `cd exploit/rust-kplant; $env:ANDROID_NDK_HOME="...\ndk\29.0.13113456"; cargo build --target aarch64-linux-android --release --features k61821x`
  - 生成バイナリを `app/app/src/main/jniLibs/arm64-v8a/libk61821x.so` にコピー後、`./gradlew assembleRelease`
- release APK（libk61821x.so に K61269 が入った誤ビルド）: `17E7F9C48E2DA6569A79218DAD61563AF66A3DBF08E6C9450940B78EAD4990A7`
- release APK（正しい K61821X ビルド・sig_enforce 反映済み）: `64461B6A217BA5AC353F8309607FE7F1E08920E43D626F8D905D29121E9534CB`
  - 注意: `--no-default-features` が必須。これを省くと default の k61269 が優先されて K61269_plant.c がコンパイルされる
  - 正しいコマンド: `cargo build --target aarch64-linux-android --release --no-default-features --features k61821x`

### 次にやること
1. ログで `[+] stage sig_enforce` を確認 → stage_write が発火したか
2. `[load] direct finit_module=0` → ロード成功か
3. まだ EPERM が出る場合: hks-dfd が `security_kernel_load_data` または `security_kernel_module_from_file` フックでも deny している可能性
   - `[+] stage sig_enforce` が出るのに EPERM が継続 → 別の LSM フック
   - 次のターゲット: security_hook_heads の kernel_module_from_file.first ポインタをゼロ化

### 次回確認するログ
- `[+] stage sig_enforce` → stage_write 成功
- `[load] direct finit_module=0` → 成功
- `[load] direct finit_module=-1 errno=1` → 別 EPERM 継続
- dmesg: `hks-dfd: phlm num--=1007,...,child-load` の有無

---

## 2026-11-26 finit_module EPERM → strip_module_sig + kptr_restrict zero from parent

### 目的
- finit_module EPERM の修正（module_sig_check が署名無効で拒否）
- missing=225 の修正（kptr_restrict=2 で kallsyms アドレスが読めない）

### 分かったこと（確認済み）
- `cap_test fd=-1 errno=9 (EBADF)` → may_init_module() 通過、capable(CAP_SYS_MODULE) = true
- `CapEff: 000001ffffffffff` = FULLCAP → fake cred 正常
- **EPERM の根本原因**: `strip_cb_alternatives` が .altinstructions を書き換えると、末尾に appended された GKI 署名が無効になり `module_sig_check()` が EPERM を返す
- kptr_restrict=2 → hks-dfd の security_sysctl hook がブロック → 子からでは CapEff=FULLCAP でも書けない

### 変更したファイル
- `exploit/src/t66127_binder.inc`: `strip_module_sig()` 追加（MODULE_SIG_STRING マーカー検出、署名バイト除去）
- `exploit/src/plant_core.inc`:
  - パイプラインに `!strip_module_sig(&buf, &len) &&` を追加（HOOKS_GATE / DIRECT_FINIT_MODULE 両経路）
  - `module_sig_enforce` への書き込み試行を追加（CONFIG_MODULE_SIG_FORCE=n の場合に効果）
  - 親 stage_write に `KPTR_RESTRICT_STATIC + g_slide` のゼロ書きを追加
- `exploit/src/K61821X_plant.c`:
  - struct に `kptr_restrict` フィールド追加
  - DPD2605 エントリに `0xffffffc0826fd9c0ULL` を設定
  - `#define KPTR_RESTRICT_STATIC (g_prof->kptr_restrict)` マクロ追加

### APK SHA-256
`B815D1C3DB7A856C2C7F973FB73D4755394585EE88EFD05B31D0E52222587369`

### 次にやること
- ログで `[load] strip_sig: removed=... unsigned_len=...` を確認 → 署名があれば除去できたことが分かる
- `module_sig_enforce` の値を確認
  - `-1`（ファイルなし）→ CONFIG_MODULE_SIG_FORCE=y（compile-time 強制）→ 追加対応が必要
  - `0` → 強制なし → strip_sig だけで解決するはず
  - `1` → runtime 変数あり → 子の write か親の stage_write で 0 にできる
- finit_module が成功（errno=0）→ missing=225 が残るか確認
  - kptr_restrict が親からゼロになっていれば missing が減るはず

### 推測
- KSU KO は GKI 署名付き → strip_sig で unsigned になる
- CONFIG_MODULE_SIG_FORCE=n の可能性が高い（元々 ENOEXEC が出た = sig_check は通過していた）
- strip_sig だけで EPERM は解消すると推測

## 2026-11-26 kptr_restrict stage_write でパニック → 削除

### 状況
- 前 APK（B815D1...）で `burst hit=1 after 42ms` の直後に再起動
- kptr_restrict stage_write（`KPTR_RESTRICT_STATIC + g_slide` への mode=0 write）が疑わしい
  - アドレス `0xffffffc0826fd9c0` が不正か read-only ページの可能性
  - stage_write 後に何もログが出ずに再起動 → カーネルパニック

### 対処
- plant_core.inc から kptr_restrict の親 stage_write ブロックを削除（K61821X_plant.c の struct フィールドとマクロは残す）
- strip_module_sig() だけで EPERM が解消するか先に確認
- missing=225 の修正は EPERM が解消してから別途対処

### APK SHA-256
`F2C59D57FADD2D512A3C8BA57DB603974066D09B44703C2122724322E47F9ABB`

### 次にやること
- `[load] strip_sig: removed=... unsigned_len=...` があれば署名除去成功
- `[load] direct finit_module=0` → ロード成功か
- まだ EPERM が出るなら module_sig_enforce の値を確認して次の手を考える

## 2026-11-26 kptr_restrict 親 stage_write 再追加 + kallsyms シンボル探索

### 目的
- kptr_restrict=0 にして /proc/kallsyms から module_sig_check / locked_down アドレスを取得
- EPERM の根本原因（module_sig_check か hks-dfd locked_down hook か）を確定する

### 分析
- `init_module` フォールバックも EPERM=1 → finit/init 両方で hks-dfd hook 158 が発火して EPERM を返している
- `/sys/kernel/security/lockdown` なし → 標準lockdown LSM 未インストール
- `module_sig_enforce=-1`（ファイルなし）→ CONFIG_MODULE_SIG_FORCE=y でsysctlが作られない可能性
  - `is_module_sig_enforced()=true` → unsigned KO → `security_locked_down(LOCKDOWN_MODULE_SIGNATURE)` → hks-dfd EPERM
- B815D1 再起動は plant1 タイミング問題（kptr_restrict stage_write とは無関係と判明）

### 変更したファイル
- `exploit/src/plant_core.inc`:
  - 親 stage_write に kptr_restrict ゼロ書き追加（`#if defined(KERNEL_61821)` ガード）
  - 子のkallsyms検索追加：`module_sig_check`, `module_sig_enforce`, `locked_down`, `security_locked_down`, `integrity_lockdown` を検索してログ出力

### APK SHA-256
`4D21E5D199A93613E4ED65FE1F49FCD9C5F78F09BA5C5CC7183AF78FDEC033E8`

### 次にやること
- ログで `[+] stage kptr_restrict` を確認 → 親のstage_write が動いたか
- `[load] kptr_restrict=0` を確認
- `[sym] ...` でmodule_sig_check / locked_down アドレスを取得
  - アドレスが取れたら次のランで該当関数をNOPするstage_writeを追加
  - `module_sig_check` を `nop; ret` に書き換え → 署名チェックをバイパス

---

## 2026-11-26 /proc/kcore プローブ追加 → kallsyms アドレス取得を試みる

### 目的
- hks-dfd が kallsyms の show_value を常に false にするため /proc/kallsyms からアドレス取得不可
- /proc/kcore (raw ELF kernel memory dump) でカーネルメモリを直接読み module_sig_check / sig_enforce アドレスを取得する

### 分かったこと（確認済み）
- kptr_restrict stage_write 成功：子は kptr_restrict=0 を読む
- /proc/kallsyms: `module_sig_check`, `security_locked_down`, `bpf_lsm_locked_down` は存在するがアドレスは 0x0 → hks-dfd の kallsyms_show_value hook が常に偽を返す
- hks-dfd dmesg: `kra=2, krsaved=2` → hks-dfd が内部で kptr_restrict=2 として追跡し、実際のカーネル変数は無視
- finit_module と init_module 両方で hks-dfd hook 158 が発火 → EPERM=1

### 変更したファイル
- `exploit/src/plant_core.inc`（DIRECT_FINIT_MODULE セクション、init_module 試行の後）:
  - `/proc/kcore` を open → ELF ヘッダ読取 → PT_LOAD セグメント列挙
  - selinux_state VA (SELINUX_STATE_STATIC + g_slide) でマッピング検証
  - `/sys/module/modules/parameters/sig_enforce` の有無と値をログ

### APK SHA-256
`E5B8B7B676BA7A28EC79A249589C27732435B2753DA15810738EBE0E43CA3FC3`

### 次にやること
- `[kcore] open=N errno=0` N>=0 → kcore 読める → 次で module_sig_check スキャン追加
- `[kcore] open=-1 errno=13` EACCES → SELinux か hks-dfd が kcore をブロック → 別手段
- `[kcore] seg0 va=... sz=...` のセグメント情報でカーネルテキストの範囲を特定
- `[kcore] sel_va=... word=... ok=1` → kcore で既知アドレスが読めるなら module_sig_check も読める

### 推測
- hks-dfd は /proc/kcore の読み取りもブロックしている可能性大（EACCES expected）
- もし kcore が読めるなら sel_va の word は selinux_state struct の先頭 8 バイト（initialized=1 などのフィールド）

---

## 2026-11-26 finit_module EPERM 原因究明 → lockdown 確認 + init_module フォールバック

### 目的
- finit_module EPERM の原因を特定する（lockdown? hks-dfd locked_down hook?）
- init_module(メモリバッファ) がフォールバックとして使えるか確認

### 変更したファイル
- `exploit/src/plant_core.inc` DIRECT_FINIT_MODULE セクション:
  - `finit_module` 後に `/sys/kernel/security/lockdown` を読み込んでログ出力
  - `finit_module` が EPERM(1) の場合、`init_module(kb, kl, "")` でメモリバッファから試行
    - `security_kernel_load_data` 経由 → `security_kernel_read_file` と異なる LSM フック経路

### APK SHA-256
`2BED1B792EBBE27AD3688DB9EC03654F7018C42BC6C91B9E69A8E91B2DFB4A77`

### 次にやること
- ログで `[load] lockdown=...` を確認
  - `none [integrity]` / `none` → lockdown 非有効（別の原因）
  - `integrity [confidentiality]` etc. → hks-dfd の locked_down hook が原因
- ログで `[load] init_module=0` → init_module 成功 → KSU ロード完了
- `[load] init_module=-1 errno=1` → EPERM 継続 → load_module 内部の問題
  - `errno=8 (ENOEXEC)` → KO フォーマット問題（別途対処）
  - `errno=12 (ENOMEM)` etc. → 別問題

---

## 2026-11-26 Cargo --features 未指定で ENGINE=k61269 / kernel mismatch になる

### 分かったこと（確認済み）

**根本原因**: `$env:CARGO_FEATURE_K61821X="1"; cargo build` という invocation は
- build.rs には `CARGO_FEATURE_K61821X` 環境変数が伝わる（`env::var_os` で読める）
- しかし Rust ソース側の `cfg!(feature = "k61821x")` は **Cargo の `--features` フラグ経由でしか有効にならない**
- 環境変数を手動でセットしても `cfg!` マクロは false のまま

**症状**:
1. main.rs の chain 選択が else ブランチ → `ENGINE=k61269 EXPLOIT=98260-6.12.69`
2. KMI 選択も else ブランチ → `PYB110_KMI=android16-6.12`
3. ksud に "android16-6.12_kernelsu.ko" を要求 → 存在しない / 別 KO
4. build.rs がキャッシュを使った場合は K61269_plant.c が使われ → DPD2605 プロファイルなし → `FAIL=probe REASON=kernel mismatch`

**根本原因の詳細**:
Cargo.toml に `default = ["k61269"]` が定義されているため、`--features k61821x` だけでは
**k61269 と k61821x の両方が有効**になる。build.rs の feats 配列は `["K61269", ..., "K61821X", ...]`
の順番で `.find()` するため、K61269 が先にマッチ → K61269_plant.c をコンパイル。
main.rs は `cfg!(feature = "k61821x")` を先にチェックするので ENGINE=k61821x は正しく出るが、
C コードは K61269_plant.c → DPD2605 プロファイルなし → kernel mismatch。

**正しいビルドコマンド（Windows）**:
```powershell
cd exploit\rust-kplant
$env:ANDROID_NDK_HOME = "C:\Users\hosig\AppData\Local\Android\Sdk\ndk\29.0.13113456"
cargo build --release --target aarch64-linux-android --no-default-features --features k61821x
```
`--no-default-features` で k61269 デフォルトを無効化し、k61821x のみ有効にする。
これで build.rs が K61821X_plant.c をコンパイルし、DPD2605 プロファイルが有効になる。

**絶対に使わないコマンド**:
```powershell
# NG1: build.rs には届くが cfg!() には効かない
$env:CARGO_FEATURE_K61821X="1"; cargo build --release --target aarch64-linux-android

# NG2: デフォルト k61269 が有効のまま。build.rs は k61269 を先に選ぶ
cargo build --release --target aarch64-linux-android --features k61821x
```

### 変更したファイルと理由

変更なし（ビルドコマンドのミスのみ）

### 修正後 APK

APK SHA-256: `C2ADADB7E988BD643D4D47F6D2848467F4CCF5E0BE7F7847E540E95BF8EB7E31`

### 追加修正（コンパイルエラー解消）

上記 APK はまだ K61269_plant.c を使っていた（kernel mismatch）。その後さらに修正:

- **問題**: `--no-default-features --features k61821x` でビルドすると 7 個のコンパイルエラー
  - `read_whole`, `bind_symbols`, `strip_cb_alternatives`, `replace_vermagic`, `write_whole` が未定義
  - 原因: これらは `t66127_binder.inc` 内に定義されているが、同ファイルは `#if defined(HOOKS_GATE)` ブロック内にのみ include されていた
  - `K61821X_plant.c` は `HOOKS_GATE` を定義しないので `DIRECT_FINIT_MODULE` ブロックから使えなかった

- **修正内容**:
  1. `exploit/src/plant_core.inc` の `#if defined(HOOKS_GATE)` を `#if defined(HOOKS_GATE) || defined(DIRECT_FINIT_MODULE)` に変更（t66127_binder.inc + I/O ヘルパーの include 範囲）
  2. `exploit/src/t61821x_syms.h` を新規作成（`#define T61821X_KSYM_COUNT 0`、空シンボルテーブル）
  3. `exploit/src/K61821X_plant.c` に `GATE_SYMS_HEADER`, `GATE_SYM_COUNT`, `GATE_SYM_NAME`, `GATE_SYM_ADDR` マクロを追加
  4. `exploit/src/t66127_binder.inc` の `add_kh_entry` 内 `GATE_TABLE_OFF` / `g_child_data` 参照を `#if defined(HOOKS_GATE)` でガード

- **修正後 APK**:
  SHA-256: `17E7F9C48E2DA6569A79218DAD61563AF66A3DBF08E6C9450940B78EAD4990A7`（バイナリのみ確認、APK は間違い）
  バイナリ確認: `PROFILE_61821X` あり、`gcea11336439a` あり、`PROFILE_61269` なし

- **追加の罠**: `gradlew assembleRelease` は `kplant` を自動でコピーしない。
  `kplant` → `app/app/src/main/jniLibs/arm64-v8a/libk61821x.so` の手動コピーが必要。
  コピー忘れると .so は古い K61269 バイナリのまま APK に入る。

- **正しい手順**:
  ```powershell
  # 1. ビルド
  cd exploit\rust-kplant
  cargo build --release --target aarch64-linux-android --no-default-features --features k61821x
  # 2. コピー（必須）
  Copy-Item target\aarch64-linux-android\release\kplant ..\..app\app\src\main\jniLibs\arm64-v8a\libk61821x.so -Force
  # 3. APK ビルド
  cd ..\..\app
  ./gradlew assembleRelease
  ```

- **最終 APK**:
  SHA-256: `F87B7AC434F6753426B91EDC9F3F254B1F5938ABFA408EACC96FB9665311165F`

期待ログ:
1. `ENGINE=k61821x EXPLOIT=98260-6.18.21` (k61269 ではなく)
2. `PROFILE_61821X=6.18.21-android17-5-gcea11336439a-abogki554936751-4k vr=1`
3. `[load] early panic_on_warn=0`
4. `[load] extract shell=0`
5. `[load] strip_cb: altinst_idx=N rela_idx=M`
6. `[load] bound=N missing=0`
7. `[load] pre_finit len=375xxx`
8. `[load] direct finit_module=0 errno=0` (成功の場合)

---

## 2026-11-26 15:00 apply_alternatives_module ENOEXEC の根本原因特定と修正

### 分かったこと（確認済み）

**問題の根本原因**:
- KSU KO（ksu.apk / libksud_universal.so に埋め込み、GKI 6.18.32 ヘッダでビルド）の
  `.altinstructions` に `ARM64_CB_BIT`（feat の bit 15, 0x8000）が立ったエントリが 125 個存在
- コールバック先は `alt_cb_patch_nops`（KO 自身の `.text`、非コアカーネルテキスト）
- vendor 6.18.21 カーネルの `__apply_alternatives()` は `is_module=true` のとき:
  ```c
  if (ALT_HAS_CB(alt)) {
      alt_cb = ALT_REPL_PTR(alt);
      if (is_module && !core_kernel_text((unsigned long)alt_cb))
          return -ENOEXEC;
  }
  ```
  → `core_kernel_text()` が KO テキストを reject → `-ENOEXEC` → `finit_module` 失敗

- KO の内訳（ksu.apk 内、raw deflate 圧縮）:
  - `.altinstructions`: 371 エントリ (12 B each)、うち CB エントリ 125 個
  - `.rela.altinstructions`: 742 エントリ (24 B each)、2個/alt
  - CB エントリは `feat=0x8029` (ARM64_CB_BIT|0x29) や `feat=0x8024` のもの
  - `alt_cb_patch_nops` は olen bytes を NOP (0xd503201f) でパッドするだけ→ 除去しても動作に影響なし

**実施した KSU KO の取り出し確認**:
- ksu.apk → `lib/arm64-v8a/libksud.so` → VA 0x288ed7 に "android17-6.18_kernelsu.ko" 文字列
- raw deflate at file offset 0xf103a, 圧縮長 0x1defb → 展開後 375,328 B

### 変更したファイルと理由

1. **`exploit/src/t66127_binder.inc`**（先頭に `strip_cb_alternatives` 関数を追加）
   - `ARM64_CB_BIT`（0x8000）が立った alt_instr エントリを `.altinstructions` と
     `.rela.altinstructions` から削除し、残エントリを詰め直す
   - `.rela.altinstructions` の `r_offset` も詰め直した位置に合わせて再計算
   - Python シミュレーションで 125→0 CB エントリ削除、rela オフセット再計算も正常を確認

2. **`exploit/src/plant_core.inc`**（line 3130 付近のパイプライン）
   ```c
   if (!bind_symbols(buf, len, slide, &missing) &&
       !strip_cb_alternatives(buf, len) &&   // ← NEW
       !replace_vermagic(&buf, &len) &&
       !write_whole(bound, buf, len))
   ```

3. **`exploit/rust-kplant/build.rs`**
   - `t61821pd_syms.h` を `rerun-if-changed` リストに追加

### 次にやること

1. APK を再ビルドして DPD2605 デバイスで実機テスト
2. `shark-run.log` / dmesg で `[load] strip_cb_alternatives: stripped=125 kept=246` が出ることを確認
3. `finit_module` が 0 を返すこと（ENOEXEC でないこと）を確認
4. KernelSU が `/sys/module/kernelsu` として出現することを確認

### APK ビルド手順（Windows）
```powershell
cd app
.\gradlew assembleDebug
Get-FileHash app\build\outputs\apk\debug\app-debug.apk -Algorithm SHA256
```

### 推測（未確認）
- CB 除去後にロードが通っても、`.altinstructions` の非 CB エントリ（246 個）は
  通常の feature-bit ベースのパッチなので vendor カーネルでも問題なく処理される見込み
- `ksud insmod` を使わず `SYS_finit_module` を直接呼んでいるので
  `module_patient_check_exists` のハングは引き続き回避される

---

## 2026-11-26 finit_module でカーネルクラッシュ（再起動）の診断

### 状況（確認済み）
- CB 除去版 APK を実行すると `[load] direct finit_module=...` ログ行が出ない前に再起動
- `[load] strip_cb_alternatives: stripped=...` ログ行も出ない
  → `.altinstructions` セクションが `elf_section_idx` で見つかっていない可能性
- `panic_on_warn=0` / `panic_on_oops=0` を設定済みでも再起動 → BUG() / panic 相当

### 変更したファイルと理由

1. **`exploit/src/t66127_binder.inc`**
   - `elf_section_idx` の結果をログ出力するよう変更（`.altinstructions` が見つかるか確認）
   - 診断目的で `if (cpucap & ARM64_CB_BIT)` を `if (1 || ...)` に変更して**全エントリをストリップ**
     → 非CBエントリが原因かどうかを切り分けるため

2. **`exploit/src/plant_core.inc`**
   - `finit_module` 呼び出し前に `logf("[load] pre_finit len=%zu\n", kl)` と `sync()` を追加
     → カーネルクラッシュ前にログをフラッシュして「finit_module 直前まで到達したか」を確認

3. APK SHA-256: `19DFC67858B7875227921CECF7B4BD04B5B00E84332A8DC2420671086789B7FE`

### 次回ログで確認すること
1. `[load] strip_cb: altinst_idx=N rela_idx=M` → N が -1 なら `.altinstructions` 未発見が原因
2. `[load] strip_cb_alternatives: stripped=371 kept=0` → 全エントリ除去確認
3. `[load] pre_finit len=375646` が出て `[load] direct finit_module=...` が出ない → finit_module 内クラッシュ確定
4. `[load] direct finit_module=0 errno=0` が出れば → 非CB alternatives が原因だった。KernelSU ロード完了を確認

### 次にやること（診断結果によって分岐）
- altinst_idx=-1 の場合: `elf_section_idx` のどのガードで失敗するか確認（e_shstrndx, ELFMAG など）
- pre_finit 後にクラッシュ（全strip でも）: KO の init 関数が BUG() / panic を起こしている。strace や pstore を試す
- finit_module=0 成功: `if (1 || ...)` を `if (cpucap & ARM64_CB_BIT)` に戻して CB のみ除去に戻す

---

## 2026-11-26 panic_on_warn の静的アドレスが間違っていた → cred chain がクラッシュ

### 分かったこと（確認済み）

**ログから判明した問題の実態：**

前回の APK ビルドが `39 up-to-date`（リビルドされていなかった）ため診断ログが反映されず。
強制リビルド後の新 APK での実行ログを見ると、`[+] stage panic_on_warn target=0xffffffe03e86bf10` （slide=0x1fbc200000）となっており、逆算すると：
`0xffffffe03e86bf10 - 0x1fbc200000 = 0xffffffc08266bf10`

これは **K61821X_plant.c の DPD2605 プロファイルにセットした静的アドレス**。
しかし README.md の正しい値は `0xffffffc0826ebf10`（差 = 0x8000）。

**クラッシュの流れ：**
1. `panic_on_warn` ステージで間違ったアドレスに書き込み → kernel RO メモリに当たってフォルト → reboot
2. `panic_on_warn` が 0 にならないため、cred chain 中のタイマー警告 (timerqueue_del WARNING) が `panic_on_warn=1` のまま発火 → panic → reboot

**最初のセッション第1回実行が成功したのは：**
`panic_on_warn_pre` ステージで kptr_restrict=0 の下 kallsyms から正しいアドレスを取得し `0xffffffea86aebf10 = 0xffffffc0826ebf10 + slide(0x2a04400000)` に書けたため。

### 変更したファイルと理由

1. **`exploit/src/K61821X_plant.c`** DPD2605 プロファイルの静的アドレスを全面修正
   | フィールド | 旧（別ビルドからのコピー） | 新（README 正確値） |
   |---|---|---|
   | selinux_state | 0xffffffc082918630 | 0xffffffc082999670 |
   | panic_on_warn | 0xffffffc08266bf10 | 0xffffffc0826ebf10 |
   | root_user | 0xffffffc082691388 | 0xffffffc0827113f0 |
   | init_user_ns | 0xffffffc0826910d8 | 0xffffffc082711140 |
   | init_ucounts | 0xffffffc082692f08 | 0xffffffc082712f88 |
   | init_groups | 0xffffffc082692a48 | 0xffffffc082712ac8 |

2. APK SHA-256: `EE83CB59B09593AC5BF55D509F6D3C521482A226C87F2DD41F3A2FD01208E28F`

### 次にやること
1. 新 APK で cred chain が通るか確認（`[verify] selinux_enforcing=0 panic_on_warn=0` が出るか）
2. `[load] strip_cb: altinst_idx=N` と `[load] pre_finit len=375xxx` が出るか確認
3. `[load] direct finit_module=0 errno=0` が出れば → 全 alternatives ストリップで解決
4. 成功したら `if (1 || ...)` を `if (cpucap & ARM64_CB_BIT)` に戻して再テスト

---

## 2026-11-26 child SIGKILL (status=0x9) → sys_exit tracepoint 未ゼロが原因

### 分かったこと（確認済み）

**根本原因**: vklp の vr モジュールが `__tracepoint_sys_exit` フック経由で子プロセスを kill する。
K61821X に `V2505A` / `g_vr` が未定義のため sys_exit tracepoint の funcs が zeroed されず、wake 後に SIGKILL 発行。
K61821P の DPD2605 プロファイル（`vr=1`, `sys_exit=0xffffffc0828a5fa0`）と同じ対処が必要。

**secondary issue**: `PLANT_WRITE_REAL_CRED` で real_cred と cred が別アドレス (rc.A ≠ fc.A) になる。
rb_erase が rc.A + 0x8 の uid/gid を汚染するため `real_cred->uid != 0`。
→ `stage_write(rc.A + CRED_UID_OFF, 0, "real_cred_uid", ...)` で修正。

### 変更したファイルと理由

1. **`exploit/src/K61821X_plant.c`**
   - `V2505A 1`, `SYS_EXIT_TRACEPOINT_STATIC (g_prof->sys_exit)`, `TRACEPOINT_FUNCS_OFF 0x38ULL` を追加
   - profile struct に `sys_exit` フィールドを追加
   - DPD2605: `sys_exit = 0xffffffc0828a5fa0ULL`（README 記載の `__tracepoint_sys_exit`）
   - `static int g_vr` を追加; `profile_check` で `g_vr = sys_exit ? 1 : 0` をセット

2. **`exploit/src/plant_core.inc`** (PLANT_WRITE_REAL_CRED ブロック)
   - `stage_write(rc.A + CRED_UID_OFF, 0, "real_cred_uid", raw, NULL)` を追加

3. APK SHA-256: `C73AB40CB748C99E8D7449F7DB1B3430503A9CC7E52F927A2A2C3B4A1659900D`

### 次回ログで確認すること

1. `[+] stage vr_sys_exit target=... mode=zero` が出る（sys_exit tracepoint zeroed）
2. `[child] woke uid=0 euid=0` が出る（child が SIGKILL されずに生存）
3. `[load] strip_cb: altinst_idx=N` と `[load] pre_finit len=375xxx` が出る
4. `[load] direct finit_module=0 errno=0` が出れば → KernelSU ロード成功

### 次にやること（診断結果によって分岐）
- child SIGKILL が続く場合: `[+] stage vr_sys_exit` が出ているか確認。出ていなければ sys_exit アドレスが間違い
- finit_module が -ENOEXEC の場合: strip_cb の結果を確認（altinst_idx=-1 → ELF parse 失敗）
- finit_module=0 成功: `if (1 || ...)` を `if (cpucap & ARM64_CB_BIT)` に戻す

---

## 2026-11-26 [load] dmesg tail: のみで KO ロードに到達しない

### 分かったこと（確認済み）

**根本原因**: `run_late_load_script` でK61821X（HOOKS_GATE 未定義）は `ksud late-load` 経路に落ちていた。
`ksud late-load` は内部で `ksud insmod` → `module_patient_check_exists` でハングし、タイムアウト後に終了。
`[load] dmesg tail:` は `run_cmd_bounded` のタイムアウト後に出力されていたため、KO ロードログが一切出ない。

HOOKS_GATE 有効時の `if (g_gate)` ブロック（extract → bind/strip_cb/replace_vermagic/finit_module）が K61821X では実行されていなかった。

### 変更したファイルと理由

1. **`exploit/src/K61821X_plant.c`**
   - `#define DIRECT_FINIT_MODULE 1` を追加
   - → `run_late_load_script` の新しい DIRECT_FINIT_MODULE ブロックを有効化

2. **`exploit/src/plant_core.inc`**（HOOKS_GATE `#endif` 直後、ksud late-load の前に追加）
   - `#if defined(DIRECT_FINIT_MODULE)` ブロック: HOOKS_GATE の g_gate パスと同等の
     extract → bind_symbols → strip_cb_alternatives → replace_vermagic → finit_module 経路
   - ksud install も同ブロック内で実行
   - ksud late-load は実行しない

3. **`exploit/rust-kplant/.cargo/config.toml`**
   - リンカパスを Windows / NDK 29 向けに更新
   - 旧: `/opt/android-sdk/ndk/28.2.13676358/...darwin-x86_64/bin/aarch64-linux-android31-clang`
   - 新: `C:/Users/hosig/AppData/Local/Android/Sdk/ndk/29.0.13113456/...windows-x86_64/bin/aarch64-linux-android31-clang.cmd`

4. APK SHA-256: `7A83A2C711AD799C38BB201B9ED6C86EA8F117E6F2F017075242C16167C10182`

### 次回ログで確認すること

1. `[load] early panic_on_warn=0` → DIRECT_FINIT_MODULE ブロックに入った
2. `[load] extract shell=0` → KO 抽出成功
3. `[load] strip_cb: altinst_idx=N rela_idx=M` → `.altinstructions` 発見
4. `[load] strip_cb_alternatives: stripped=371 kept=0` → 全エントリ除去（`if (1 || ...)` のまま）
5. `[load] bound=N missing=0`
6. `[load] pre_finit len=375xxx`
7. `[load] direct finit_module=0 errno=0` → KernelSU ロード成功
8. `[load] mod=1`
9. `[load] dmesg tail:` → ここで初めてdmesg

### 次にやること（診断結果によって分岐）
- extract shell≠0 の場合: KO 抽出失敗。ksud / PYB110_FILES_DIR 環境変数を確認
- altinst_idx=-1 の場合: ELF parse 失敗。elf_section_idx のガードを確認
- finit_module=-1 errno=8 (ENOEXEC) の場合: strip_cb が不完全。全エントリ除去確認
- finit_module=0 成功: `if (1 || ...)` を `if (cpucap & ARM64_CB_BIT)` に戻す

---

## 2026-11-26 child SIGKILL (status=0x9) → real_cred ステージが欠落

### 分かったこと（確認済み）

- cred chain: `fake_cred` ステージはあるが `real_cred` ステージがない → vklp が `real_cred != cred` を検出して SIGKILL
- 根本原因: `plant_core.inc` の real_cred 書き込みが `#if defined(PLANT_WRITE_REAL_CRED)` ガードで囲まれており、`K61821X_plant.c` にこのマクロが未定義だった
  - `K61821P_plant.c` には `#define PLANT_WRITE_REAL_CRED 1` が既に存在
  - `K61821X_plant.c` には未定義 → DPD2605 は K61821X エンジン使用のためスキップ

### 変更したファイルと理由

1. **`exploit/src/K61821X_plant.c`**（line 9 付近）
   - `#define PLANT_WRITE_REAL_CRED 1` を追加
   - `OFF_TASK_REAL_CRED = 0x900` は `KERNEL_61821` 定義時に plant_core.inc が設定済みなので追加不要

2. APK SHA-256: `EEC7BEB91DBBE0C77760D268E72643648F3CE6CABA97789069B00D2D7F73E66F`

### 次にやること

1. 新 APK で `[+] stage real_cred target=0x...` が出ることを確認
2. child が uid=0 で起動すること（`[child] woke uid=0 euid=0`）を確認
3. `[load] strip_cb: altinst_idx=N` → finit_module へ到達するか確認
4. finit_module=0 成功を確認
5. 成功したら `if (1 || ...)` → `if (cpucap & ARM64_CB_BIT)` に戻す

---

## 2026-11-26 finit_module errno=1 (EPERM) → 診断ログ追加

### 状況（確認済み）

- 前回: `[load] direct finit_module=-1 errno=1`（EPERM）で失敗
- cred chain: 全成功（uid=0 euid=0 確認済み、selinux zeroed、vr zeroed）
- `strip_cb_alternatives: stripped=371 kept=0` ✓ → ENOEXEC は解消済み
- dmesg: `hks-dfd: phlm num--=1007,23435,child-load` が module load 試行時に出る
- `missing=225` → kptr_restrict で /proc/kallsyms がゼロを返し bind_symbols が失敗

### 分析

EPERM (errno=1) の原因候補:

1. **`modules_disabled=1`**: Android カーネルが boot 時に設定する one-way latch。
   これが原因なら `may_init_module()` → `!capable(CAP_SYS_MODULE) || modules_disabled` で即 EPERM。
   /proc から 0 に戻すことはできない（カーネルが書き込みを無視）→ kernel memory write が必要。

2. **`CAP_SYS_MODULE` が cap_effective に含まれない**: fake cred が uid/gid のみ変更で
   capability bits を設定していない可能性。

3. **hks-dfd ベンダー LSM**: `security_kernel_module_from_file` フックが EPERM を返す。

### 変更したファイルと理由

1. **`exploit/src/plant_core.inc`**（DIRECT_FINIT_MODULE ブロック）
   - bind_symbols 呼び出し前に `/proc/sys/kernel/kptr_restrict` に "0" を書き込む
     （uid=0 + SELinux disabled なのでアクセス可能）
   - `kptr_restrict` と `modules_disabled` の値をログ出力
   - finit_module 直前に `log_kernel_flags("pre-finit")` を追加
   - 目的: modules_disabled と kptr_restrict の値を次回ログで確認する

2. APK SHA-256: `A02CE5816F89B168456536BCAB86BCFC89FCF4CCFE2C95C821B35DA20BB2C11B`

### 次回ログで確認すること

1. `[load] kptr_restrict=0 modules_disabled=X` → modules_disabled の値
2. `[diag] pre-finit kptr=0 perf=X moddis=X` → finit 直前の状態
3. `[load] bound=N missing=0`（kptr_restrict=0 後の再 bind で missing 減少するか）
4. `[load] direct finit_module=-1 errno=1` が継続するか

### 次にやること（診断結果によって分岐）

- **modules_disabled=1 の場合**:
  `0xffffffc0826fd9c0`（kptr_restrict の static addr、README 記載）から KASLR を逆算し、
  kallsyms で `modules_disabled` の runtime addr を取得。
  親プロセスの `stage_write` で kernel memory を 0 に書き込む。
  → `K61821X_plant.c` の profile に `kptr_restrict_static` と `modules_disabled_static` を追加。

- **modules_disabled=0 の場合**:
  `hks-dfd` LSM フックまたは capability 問題。次のアプローチを検討。

---

## 2026-11-26 hooks_defend kpkon 無効化でfinit_module EPERM を回避

### 目的
- hooks_defend.ko の kprobe が `load_module` をフックして EPERM を返す原因を除去
- `/sys/kernel/bsp_security/kpkon` に "0" を書き込んで kprobe を無効化してから finit_module を呼ぶ

### 分かったこと（確認済み）

**hooks_defend.ko 解析結果** (vendor_boot ramdisk 内 LZ4 解凍 → cpio → .ko):
- kpkon_store (.text+0x1748): `kstrtou8` → "0" でリスト操作（kprobe unregister 相当）
- sysfs attr mode: 0x180 (0600 rw------) → root で書き込み可
- kpkon_store は `insko_dfd_on` (.bss+0x8) を参照しない → insko_dfd_on をゼロ化する必要なし
- sysfs path: `/sys/kernel/bsp_security/kpkon`

### 変更したファイルと理由

1. **`exploit/src/plant_core.inc`** (DIRECT_FINIT_MODULE ブロック内、sync() 直前)
   - kpkon sysfs に "0" を書き込む処理を追加
   - `open("/sys/kernel/bsp_security/kpkon", O_WRONLY)` → `write(kpfd, "0", 1)`
   - 失敗しても finit_module は継続（エラーのみログ出力）
   - **注意**: 誤って HOOKS_GATE ブロック内の `#if defined(DIRECT_FINIT_MODULE)` に配置していた（コンパイルされない）→ DIRECT_FINIT_MODULE ブロック（line ~3268）内の正しい位置に移動済み

### APK SHA-256
- `C84A29735E613364A468E5BA2BF9712E5554DD4510386239FC9A2EB93D439AFF` : kpkon コード入り (kpkon_fd=-1 判明)
- `7712A2C146B3F340587F3EBCC0FBE5547FD04DD8854E0BF7C4AAF803D3BC912B` : kpkon errno + bsp_dir 診断追加
- `44822D0AE585C526D9171F4790D73C5B991DF9815CD8F02EAF1A354CDE8B5921` : kpkon コードなし (HOOKS_GATE 内に誤配置)

### 次回ログで確認すること
1. `[load] kpkon_fd=N` (N>=0) → sysfs ファイルを open できた
2. `[load] kpkon_wr=1 errno=0` → "0" の書き込み成功
3. `[load] direct finit_module=0 errno=0` → EPERM 解消・KSU ロード成功
4. `[load] kpkon_fd=-1` → sysfs ファイルが存在しない / SELinux ブロック
5. `[load] kpkon_wr=-1 errno=1` → 書き込み EPERM（権限不足）

### 次にやること
- kpkon_fd=-1 の場合: hooks_defend がロードされていないかパスが違う
  - 確認: `/sys/kernel/bsp_security/` ディレクトリの内容をログ出力する診断を追加
- kpkon_wr errno=1 の場合: SELinux か uid 問題
  - uid=0 は確認済みなので SELinux の可能性 → selinux zeroed 後に書き込んでいるはずなので再確認
- finit_module=0 成功: `if (1 || ...)` を `if (cpucap & ARM64_CB_BIT)` に戻す

---

## 2026-11-26 finit_module EPERM 原因特定のための診断追加

### 分かったこと（確認済み）

前回ログ:
- `[load] kptr_restrict=2 modules_disabled=0` → modules_disabled=0 は確認済み（原因ではない）
- `[diag] pre-finit kptr=2 perf=-1 moddis=0`
- `[load] direct finit_module=-1 errno=1` → EPERM 継続
- `hks-dfd: kh_in_ret=0, 158` と `hks-dfd: phlm num--=1007,24807,child-load` が dmesg に出現

### 分析（推測と確認済みを区別）

**確認済み**:
- `modules_disabled=0` → may_init_module() の modules_disabled チェックは通る
- kptr_restrict=2 → 子プロセスからの書き込みが失敗（write(kfd, "0", 1) が silent fail）
- `panic_on_warn` 書き込みは成功する（同じ /proc/sys/kernel/ ファイルでも）

**推測（要確認）**:
- kptr_restrict 書き込み失敗 = CAP_SYSLOG（bit 34）が effective でない
- finit_module EPERM = CAP_SYS_MODULE（bit 16）が effective でない
- 仮説A: fake cred の cap_effective レイアウトが cred 構造体のオフセットとズレている
- 仮説B: hks-dfd が `security_capable()` フック経由でCAP_SYS_MODULE / CAP_SYSLOG を deny
- 仮説C: hks-dfd が `security_kernel_module_from_file()` フックで deny（may_init_module は通る）

**key observation**: hks-dfd dmesg ログが出ることは finit_module の呼び出しが kernel 内部まで到達していることを示す（may_init_module 前で EPERM なら hks-dfd hook は発火しない可能性）

### 変更したファイルと理由

**`exploit/src/plant_core.inc`** (DIRECT_FINIT_MODULE, finit_module 呼び出し直前)
- `finit_module(-1, "", 3)` テストを追加:
  - fd=-1 で呼ぶと `may_init_module()` → (EBADF でなく EPERM なら capable 失敗)
  - **EBADF(9) が返れば**: capable(CAP_SYS_MODULE) = true → may_init_module 通過、EPERM は security_kernel_module_from_file から
  - **EPERM(1) が返れば**: capable 失敗 または modules_disabled (moddis=0 は確認済み) → capability 問題確定
- `/proc/self/status` から `CapEff:` と `CapPrm:` を読み出してログ出力:
  - `CapEff: 0000001fffffffff` のような値が出れば FULLCAP が effective
  - `CapEff: 0000000000000000` なら fake cred の cap_effective が反映されていない

APK SHA-256: `9A2F39365D79A542AC2CD9CE6CB713569D0641008A3FB146A2F1A5A82F3DF8E4`

### 次回ログで確認すること

1. `[load] cap_test fd=-1 rc=-1 errno=X`
   - errno=9 (EBADF): capable OK → EPERM は hks-dfd security_kernel_module_from_file
   - errno=1 (EPERM): capable NG → cap_effective が FULLCAP でない
   - errno=14 (EFAULT): capable OK、uargs コピー失敗（""は問題ないはずなので通常ない）
2. `[load] CapEff: XXXXXXXXXXXXXXXXX` → 実際の capability bits を確認
3. `[load] CapPrm: XXXXXXXXXXXXXXXXX`

### 次にやること（診断結果によって分岐）

**cap_test errno=EBADF かつ CapEff=FULLCAP の場合**:
- EPERM は `security_kernel_module_from_file` からの hks-dfd deny
- hks-dfd の `security_kernel_module_from_file` フックを無効化する必要がある
- 親プロセスから `stage_write` で `security_hook_heads.kernel_module_from_file.first` を 0 にする方法を検討
- kptr_restrict の static addr (0xffffffc0826fd9c0) を使って親から kallsyms 読み取り可能にする

**cap_test errno=EPERM かつ CapEff≠FULLCAP の場合**:
- fake cred の cap_effective レイアウトがズレている
- plant_core.inc の c[6]〜c[10] のオフセット計算を再確認
- BTF から cred 構造体の正確なオフセットを取得して修正

**cap_test errno=EPERM かつ CapEff=FULLCAP の場合**:
- hks-dfd が `security_capable()` フックで deny している
- `security_hook_heads.capable.first` の zeroing を検討

---

## 2026-11-27 kpkon ENOENT → readdir で /sys/kernel/bsp_security/ の実ファイル名を特定

### 状況（確認済み）

前回ログ:
- `[load] bsp_dir=3 errno=22` → ディレクトリ `/sys/kernel/bsp_security/` は存在する
- `[load] kpkon_fd=-1 errno=2 (ENOENT)` → `kpkon` というファイルは存在しない
- sysfs の実際の属性名が不明

### 変更したファイルと理由

1. **`exploit/src/K61821X_plant.c`**（include 追加）
   - `#include <dirent.h>` を追加（opendir/readdir/closedir の使用に必要）

2. **`exploit/src/plant_core.inc`** (DIRECT_FINIT_MODULE, kpkon ブロック)
   - `bsp_dir` 存在確認を `opendir` + `readdir` ループに置き換え
   - ディレクトリ内の全エントリを `[load] bsp_ent=<name>` としてログ出力
   - kpkon の open 試行はそのまま残す（既存の判定ロジックは変えない）

### APK SHA-256
`8D1545E2F4C0689848B5C5ED40079639E62B9F6F90AF25860A4B094DC7512709`

### 次回ログで確認すること
1. `[load] bsp_ent=<実際のファイル名>` → 正しい属性名を取得
2. 属性名が判明したら open パスを修正して再ビルド

---

## 2026-11-27 open パスを insko_dfd_on に修正（kpkon は存在しなかった）

### 分かったこと（確認済み）

前回ログの readdir 結果 `/sys/kernel/bsp_security/` 実エントリ:
`kptr_dfd_on, compile_mode, def_on, dbgfs_dfd_on, unlocked, write_hash,
khs_num, vusb_msg, vroot_authed, em_authed, insko_dfd_on, rem_authed, token_hwid`

- `kpkon` は存在しない → 以前の hooks_defend.ko RE での attr 名特定が誤りだった
- `[load] kpkon_fd=-1 errno=2 (ENOENT)` の原因はこれ
- finit_module のゲートは `insko_dfd_on`（**ins**ert **KO** **d**e**f**en**d** **on**）と判断
  - dmesg の `hks-dfd: phlm num--=...,child-load`（pre-hook load module, hook 158）が EPERM 経路
  - `*_dfd_on` は 1=防御ON のトグル → "0" 書き込みで OFF

### 変更したファイルと理由

1. **`exploit/src/plant_core.inc`**（DIRECT_FINIT_MODULE, 旧 kpkon ブロック）
   - open パスを `kpkon` → `insko_dfd_on` に変更
   - ログタグを `kpkon_fd/kpkon_wr` → `insko_fd/insko_wr` に変更
   - readdir による bsp_ent ダンプは確認用にそのまま残置

### APK SHA-256
`83D6AEC51200AD86FE67C27AA2F95EC3D04E62AFA2F65D578C5F36BC13E674F7`
（.so 再コンパイル済み: PROFILE_61821X あり / PROFILE_61269 なし / insko_dfd_on 文字列あり）

### 次回ログで確認すること
1. `[load] insko_fd=N errno=0`（N>=0）→ sysfs を open できた
2. `[load] insko_wr=1 errno=0` → "0" 書き込み成功
3. `[load] direct finit_module=0 errno=0` → EPERM 解消・KSU ロード成功

### 次にやること（分岐）
- `insko_fd=-1 errno=13` (EACCES) → SELinux ブロック（selinux zeroed 後のはずだが再確認）
- `insko_wr` 成功でも finit_module EPERM 継続 → ゲートが別。次は `def_on`（マスタ防御）に "0"
- finit_module=0 成功 → `if (1 || ...)` を `if (cpucap & ARM64_CB_BIT)` に戻して再テスト

### 実機ログ結果（確認済み）
- `[load] insko_fd=3 errno=0` → open 成功（パスは正しい）
- `[load] insko_wr=-1 errno=1` (EPERM) → **write が store ハンドラに拒否された**
- `[load] direct finit_module=-1 errno=1` → EPERM 継続、dmesg `hks-dfd: kh_in_ret=0, 158` / `phlm num--=...,child-load`
- errno=1 (EPERM) であって errno=13 (EACCES) ではない → SELinux file perm ではなく
  **insko_dfd_on の store 関数自身が認可チェックで EPERM を返している**
- CapEff/CapPrm=000001ffffffffff（FULLCAP）なので capability 不足ではない

### 分析（推測）
- bsp_security のエントリ `unlocked` / `write_hash` / `vroot_authed` / `em_authed` /
  `rem_authed` / `token_hwid` は認証機構 → `*_dfd_on` 系トグルは unlock 済みでないと書けない
- insko_dfd_on_store は先頭で `if (!unlocked / !authed) return -EPERM;` 相当のガードを持つと推測
- 回避案は2系統:
  1. **sysfs 認可を満たす**: write_hash に正しいトークン/ハッシュを書いて unlocked=1 にする
     → トークンがデバイス/ベンダ固有で、RE で算出法が分かるか不明
  2. **sysfs を使わず kernel memory write で直接無効化**（親の stage_write 流用）
     - insko_dfd_on は .bss+0x8（旧RE）。これを 0 にするか、load_module フック本体を潰す
     - 問題: hooks_defend は loadable module → アドレスはモジュール領域の動的配置で
       静的 KASLR slide とは別。runtime base を得る必要
     - /proc/modules は uid=0 でも hks-dfd phmdop フック/kptr_restrict で base が潰される可能性

### 次にやること（次セッションの目的候補）
- **hooks_defend.ko を vendor_boot.img から抽出して RE**（REA tools）
  - `insko_dfd_on_store`（または対応する store）の EPERM ガード条件を特定
  - `unlocked` のセット経路（write_hash のトークン検証ロジック）を解析
  - モジュール .bss / フック関数ポインタの runtime base 取得手段を検討
- 抽出手順: vendor_boot.img → vendor ramdisk (LZ4) → cpio → hooks_defend.ko を探す

---

## 2026-11-27 hooks_defend.ko RE → load_module ブロックのゲートを特定

### 抽出手順（確認済み・再現可能）
- `vendor_boot.img`（VNDRBOOT v4, page=4096）→ ヘッダ直後に vendor_ramdisk
  - ramdisk table 2エントリ: frag0 type=1(通常), frag1 type=2(recovery)
  - frag0 は LZ4 legacy（magic 02214c18）→ ブロック単位展開 → cpio(newc 070701)
- cpio 内 `lib/modules/hooks_defend.ko`（69968B, ELF arm64 relocatable, not stripped）
- 抽出スクリプトは scratchpad: parse_vboot.py / unlz4_legacy.py / cpio_find.py
- 関連: `vivo_bsp_security.ko` も同梱。デバイスは vivo/iQOO 系（dpd2605）

### 分かったこと（確認済み・llvm-objdump で逆アセンブル）
- REA の深層プロバイダは Windows で arm64 ELF 非対応 → NDK の llvm-objdump を使用
- hooks_defend.ko は static 関数が畳まれシンボルは init_module / sub_4D24 のみ。
  sysfs attr 名（insko_dfd_on 等）はこのモジュールにも vendor_boot ramdisk にも**無い**
  → attr を作るのは vendor_dlkm/system_dlkm 側の別モジュール（未入手）
- .rodata に **avb_rsa_verify / modpowF4 / iavb_parse_key_data**（RSA署名検証）
  → 防御トグルの sysfs 書き込みは RSA署名トークンで認証 → 鍵なしでは偽造不能
  → 実機で `insko_wr=-1 errno=1 (EPERM)` だったのはこの認証ガード

**load_module フックの構造（.text オフセット, モジュール先頭=.text基準）:**
- フック本体（kretprobe風 dispatcher）= `.text+0x3144`
  - 状態機械。初期状態 78(0x4e) → `func_13b8()` と `func_1be0()` を評価
  - **`func_13b8()!=0` または `func_1be0()!=0` のとき** state55 の処理に入り、
    probed 関数のリターンコンテキストを書き換えて load_module を強制エラー化
    （`[x19]=-1`, `[x19+0x108] &= ~0x600`）→ finit_module が EPERM
  - dmesg `phlm num--=1007,<pid>,<comm>` / `kh_in_ret=0, 158` はこの経路
- **`func_13b8` = `.text+0x13b8`（primary gate, 8命令）:**
  ```
  w9 = *(u32*).data[0x0]; w8 = *(u32*).data[0x16c]
  return (w9==0xDEADBEEF && w8==0xDEADBEEF) ? 0 : 1
  ```
  → 通常（マジック未設定）は 1=ブロック。`.data[0]` と `.data[0x16c]` を
    `0xDEADBEEF` にすると 0=通過
- **`func_1be0` = `.text+0x1be0`（secondary gate）:**
  ```
  P = *(void**).data[0x8]
  if (!P) { log "pds null"; return 1; }          // 既定は NULL → ブロック
  return (P[0]==.data[0x10] && P[8]==.data[0x20] && P[0x10]==.data[0x30]) ? 0 : 1
  ```
- 別経路: `.text+0x32e4`（state98, 自己整合性）は `.data+0x6d8` のリストを
  magic 0xCAFEBABE で検証（呼び出し元アドレスの allow 判定, hook id 158）

### 結論（回避方針）
load_module ブロックを解除するには、フックが **両ゲートとも 0** を返す必要がある：
1. `.data[0x0] = 0xDEADBEEF`、`.data[0x16c] = 0xDEADBEEF`（func_13b8 通過）
2. func_1be0 を通過（`.data[0x8]` に整合する構造体 P を用意 or ポインタ整合）
→ RSA認証付き sysfs 経路はこのマジック/構造を書くためのものに過ぎず、
   **親の kernel memory write 原語で hooks_defend の .data に直接書けば認証を完全迂回できる**

### 次にやること（次セッション）
- **hooks_defend モジュールの runtime base 取得**が鍵（.data の実アドレス算出に必要）
  - 候補A: 親から `modules` リスト（静的シンボル）を walk して hooks_defend の module 構造体 → module_mem[MOD_DATA].base を得る
  - 候補B: /proc/modules（kptr_restrict=0 を親 stage_write 済み。ただし phmdop フックが潰す可能性）
- 回避の実装候補（いずれか）:
  - (data書き) `.data[0]`,`.data[0x16c]`=0xDEADBEEF + func_1be0 整合を構築
  - (code patch) `func_13b8`/`func_1be0` を `mov w0,wzr; ret` にパッチ（モジュール text は
    RO の可能性 → physmap エイリアス経由の書き込みが必要か要確認）
  - いずれも「2ゲート両方 0」を満たせば finit_module が通る
- 未解析: func_1be0 の .data[0x10/0x20/0x30] と P の初期化経路（どの store が設定するか）、
  init_module でのフック登録方式（fprobe/kprobe）

---

## 2026-11-27 modules walk 実装（hooks_defend .data 読み取り + 未認証 auth ビット試行）

### 設計上の重大な制約（確認済み・ソース読解）
- K61821X の **read 原語は tracefs+kprobe ベース**（`rd_u64`/`rd_batch`, 非HOOKS_GATE版
  plant_core.inc 1565-1677）。root の子プロセスでのみ動作、**読み取り専用**
- **kernel write は親の UAF plant（stage_write）のみ**。親は static アドレス(+slide)にしか
  書かず、任意アドレス read を持たない（K61821X は PLANT_PANIC_PREZERO 未定義）
- 結論: **子は hooks_defend .data base を発見できるが kernel write できない**。
  「子が walk → 0xDEADBEEF を書く」は書き込み主体(親)が実行時アドレスを知らず直接不可
- 既存 HOOKS_GATE の gate 無効化は kernel write ではなく、**未認証 sysfs auth ビット**
  （rem_authed/em_authed/vroot_authed/unlocked = "1"）の書き込み（plant_core.inc 2526-2531）

### 既存インフラの再利用（発見）
- `rd_walk_module()`（plant_core.inc 1932）は modules リストを辿り **"hooks_defend" を名前で発見**
- `rd_data_section()`（1969）は module_sect_attrs 経由で **.data の runtime アドレス**を取得
  （6.18.21 は bin_attribute 配列形式, GATE_SECT_BIN_ATTRS）
- `rd_mod_index()` は /proc/modules から index のみ取得（アドレス0化の影響なし）
- これらは `#if defined(HOOKS_GATE)` ガード内で K61821X では未コンパイルだった
- `modules` 静的VA = **0xffffffc0827986b8**（ports/dpd2605/README.md の kallsyms 行）

### 変更したファイルと理由
1. **`exploit/src/K61821X_plant.c`**
   - profile struct に `modules` フィールド追加、DPD2605 に 0xffffffc0827986b8 設定
     （他2プロファイルは 0ULL）
   - `#define GATE_MOD_SECT_ATTRS 0x4f8`（K61821P と同一カーネル）, `GATE_SECT_BIN_ATTRS 1`
   - `static unsigned long long g_gate_modules;` 追加、profile_check で `= g_prof->modules`
2. **`exploit/src/plant_core.inc`**
   - `#if defined(HOOKS_GATE)`（1711-2856）を3分割:
     - primitives(write_str/rd_setup/rd_batch/rd_u64)= HOOKS_GATE のまま
     - **module walk 群(rd_mod_index/rd_node/rd_scan/rd_walk_module/rd_data_section/rd_bytes)
       = `HOOKS_GATE || DIRECT_FINIT_MODULE`** に拡大
     - gate固有(gate_perm_ok 以降)= HOOKS_GATE のまま
   - DIRECT_FINIT_MODULE の子ブロック（旧 insko_dfd_on 書き込み）を置換:
     - modules walk → hooks_defend .data base 取得
     - gate words 読み取りログ: `[hd] m0 / m16c`(func_13b8), `P`(.data[0x8]),
       `d10/d20/d30`, `P0/P8/P16`(func_1be0 整合性)
     - 未認証 sysfs auth ビット試行: unlocked/vroot_authed/em_authed/rem_authed に "1"
     - 書き込み後に m0/m16c を再読み取り（どのビットが gate を動かすか判定）

### APK SHA-256
`4C8244C7DF88042B4D8BE93352D94776F1B4507063E8F535A921CE1D831F7991`
（.so 再コンパイル済み: PROFILE_61821X / vroot_authed / [hd] data あり, PROFILE_61269 なし）

### 次回ログで確認すること（決定的データ）
- `[hd] modules=0x... head=0x...` → modules head 読めたか
- `[hd] mod=0x...` / `[hd] data=0x...` → hooks_defend .data base 取得成功か
- `[hd] m0=0x... m16c=0x...` → func_13b8 マジックの**実機の現在値**
  （RE の 0xDEADBEEF 仮説を検証。既に 0xdeadbeef なら func_13b8 は通過、ブロックは別）
- `[hd] P / d10/d20/d30 / P0/P8/P16` → func_1be0 が既定で一致（通過）しているか
- `[hd] <bit> wr=1 errno=0` → 未認証ビット書き込み成功
- `[hd] after-auth m0/m16c` → auth ビットで gate words が変化したか
- `[load] direct finit_module=0` → この時点で成功なら sysfs 経路で解決

### 次にやること（分岐）
- auth ビットで finit_module=0 → 完了（最小実装）
- m0/m16c が 0xdeadbeef でブロック継続 → func_13b8 は無関係、別ゲート特定へ RE 再開
- kernel write が必須と判明 → 子→親の address handoff を実装
  （子が .data VA を pipe で親へ → 親が追加 stage_write で 0xDEADBEEF 書き込み）

---

## 2026-11-27 子に slide/modules が渡っておらず [hd] 不発 → pipe handoff 修正

### 実機ログ結果（前 APK 4C8244... ）
- `[hd]` 行が**一切出ず**、bsp_ent → `direct finit_module=-1 errno=1` に直行
- 原因（確認済み・ソース読解）:
  - 子は `/proc/self/exe wait <mode>` で**再exec**される（plant_core.inc 4886）
  - 子は fake_a/child_task/marker_off を wake パイプ(fd3)の `ex[3]` で受信（5081）
  - **slide と g_gate_modules は HOOKS_GATE 経路のみ**（slide=pipe 4999, modules=argv 4876/5375）
  - 非gate(K61821X)の子では `g_child_slide==0` かつ `g_gate_modules==0`
    → `if (g_gate_modules)` が false で [hd] ブロックごとスキップ

### 変更したファイルと理由
**`exploit/src/plant_core.inc`**（非gate の親→子 handoff を拡張）
- 親送信側（"waking child" 後, `if (g_fake_stage)` 非gate分岐）:
  `ex[3]` → `ex[5] = {fake_a, child_task, marker_off, g_slide, g_gate_modules}`
- 子受信側（wait_child_main, `#if !g_gate` の ex 読み取り）:
  `ex[5]` 受信し `g_child_slide = ex[3]`, `g_gate_modules = ex[4]` を設定
- これで非gate の子でも modules walk に必要な slide/modules head が揃う

### APK SHA-256
`82A7B3417EEED7164AC5C525856B9C5BD853A30C12DD5612D99207B937BB3264`

### 次回ログで確認すること
- `[hd] modules=0x... head=0x...` → ようやく [hd] ブロックが動く
- `[hd] mod=0x... data=0x...` → hooks_defend .data base 取得
- `[hd] m0 / m16c / P / d10-d30 / P0-P16` → ゲート変数の実機値（RE 検証）
- `[hd] <bit> wr / after-auth m0/m16c` → 未認証 auth ビットの効果
- `[load] direct finit_module=0` → sysfs 経路で解決なら完了

### 実機ログ結果（APK 82A7B341... ）★ブレイクスルー
```
[hd] modules=0xffffffda105986b8 head=0xffffffda0dca96c8
[rd] found i=47 node=0xffffffda0ac5cfc8 name=hooks_defend
[hd] mod=0xffffffda0ac5cfc0  data=0xffffffda0ac5c6c8   ← modules walk 成功
[hd] m0=0xdeadbeef m16c=0x64613130deadbeef P=0xffffff808bcaae80
[hd] d10=0xfd430f79e36ee984 d20=0xaf04a82be3f4dad3 d30=0xe3aefd00566bc28a
[hd] P0=0xfd430f79e36ee984 P8=0xaf04a82be3f4dad3 P16=0xe3aefd00566bc28a
[hd] unlocked/vroot_authed/em_authed/rem_authed wr=-1 errno=1 (全 EPERM)
[hd] after-auth m0=0xdeadbeef m16c=...deadbeef   ← 変化なし
[load] direct finit_module=-1 errno=1
```

### 判明した事実（確認済み）＝RE の修正
1. **modules walk 完全動作**: hooks_defend の struct module と .data runtime base を取得可能
   （slide=0x198de00000, data=0xffffffda0ac5c6c8。pipe handoff 修正が効いた）
2. **func_13b8 は既に通過**: `.data[0]`=0xdeadbeef, `.data[0x16c]` 下位32bit=0xdeadbeef
   → vendor が通常ブートで設定済み。**0xDEADBEEF は鍵ではなかった**（前 RE の誤り）
3. **func_1be0 も既に通過**: P[0]==d10, P[8]==d20, P[0x10]==d30 全一致（自己整合トークン成立）
4. **未認証 auth ビットは全て EPERM**（unlocked/vroot/em/rem_authed）→ sysfs 経路は全滅
5. **実際のブロック = whitelist（func_32e4, state98 経路）**
   - dmesg `kh_in_ret=0, 158` = func_32e4(.text+0x32e4) が 0 を返した＝child-load が
     whitelist 未登録
   - func_32e4: `.data+0x6d8` のリスト（先頭 magic 0xCAFEBABE）を二分探索し
     `[current_task+0x720]` を照合。登録なし→0→state55→ブロック

### 迂回方針（確定）＝func_1d08 で whitelist を飛ばす
dispatcher state98: `if (func_1d08() != 0) → state240 → ALLOW`（whitelist をスキップ）。
- **func_1d08（.text+0x1d08）は `g[8]` バイトを返す**（g[14] 認証バイト配列; checksum 一致時）
  - checksum は g[0..4] と g[w19](w19∈{0,4}) のみ使用 → **g[8] 書き換えは checksum を壊さない**
  - 現在ブロック = func_1d08 が 0 を返した = **g[8]==0**
- → **g[8] を非0 にすれば func_1d08≠0 → state240 → ALLOW**
  - 既存 mode=2（fake ポインタ書き込み, 8byte 非0値）を g[8] アドレスに撃てば g[8]≠0 になる見込み
    （副作用: g[9..15] も上書き。load_module 一発には影響小の見込みだが要検証）
  - g[] の .data 内オフセットは既存 `gate_scan_g()`（perm[14]=0..13 の並びを signature 走査）
    で特定可能。g[8] = data + g_off + 8

### 書き込みの制約と handoff（実装の核心）
- **子は kernel write 不可**（tracefs read のみ）。書き込みは親の run_plant/stage_write のみ
- 子が g[8] の runtime VA を発見 → **親へ報告 → 親が run_plant(g8_addr, mode)** が必要
- **雛形は既存 HOOKS_GATE にあり**: 子が `rep.targets[]`（フック VA）を報告し、
  親が `run_plant(rep.targets[i], ..., 0)` でゼロ書き（plant_core.inc 5688-5718）
- K61821X でこれを流用: 子が g[8] VA を child_report に載せ、親がラウンドトリップで書く

### 次にやること（次セッション）
1. run_plant の書き込み値セマンティクスを確定（mode0=0 / mode2=ポインタ。g[8]≠0 にできる mode を選ぶ。
   8byte 幅で g[9..15] 破壊の可否も確認。必要なら 1byte 書き or 安全な非0値）
2. 子→親 handoff の実装:
   - 子（round0, finit 前）: gate_scan_g で g_off 特定 → g[8] VA を child_report に格納 → 親待ち
   - 親: child_report から g8_addr を読み `run_plant` で非0書き → ack
   - 子: ack 後に finit_module
   - HOOKS_GATE の rep.targets フロー（4992付近の子 / 5688付近の親）をなぞる
3. 失敗時の代替: func_1d08 の checksum を壊す経路（g[9]≠1 なら func_1d08=1→ALLOW。
   ただし値依存で不安定）、または whitelist（.data+0x6d8）へ child token を追加

---

## 2026-11-27 gate word 子→親 handoff を実装（checksum 破壊で fails open）

### 方針確定（既存 HOOKS_GATE の proven 戦略を流用）
- `rd_gate_word`（HOOKS_GATE）の戦略 = g[14]/perm[14] の signature を走査し、
  **g[perm[7]] の 8byte 境界ワードをゼロ書き → g[] checksum 破壊 → func_1d08 が fails open
  → dispatcher が ALLOW**（whitelist を回避）。perm7 = perm 配列の [7] 番目
- `child_report` に既存の未使用フィールド `gate_addr` があり、これを流用

### 既存アーキテクチャ（確認済み）
- read = tracefs+kprobe（root の子のみ）、write = 親の run_plant/stage_write のみ
- 子は再exec され round0 で fd3(wake)/fd4(report) を介し親と通信
- HOOKS_GATE は round0 で leak_hook_targets→rep.targets を報告、親が run_plant でゼロ書き、
  "G" ack→子が続行、という handshake を既に持つ（これを非gate にミラー）

### 変更したファイルと理由
**`exploit/src/plant_core.inc`**
1. `direct_gate_word()` 新規（共有ブロック内, `#if DIRECT_FINIT_MODULE`）
   - rd_walk_module→rd_data_section→rd_bytes で .data 先頭 0x800 を読み、
     perm[14]=0..13 の並びを走査して g[]/perm[] offset を特定
   - `perm7 = perm[7]`; `gate_word = (data + off + perm7) & ~7` を返す（読み取りのみ）
2. 子 round0（rep 送信直前, `#if DIRECT_FINIT_MODULE`）:
   `rep.gate_addr = direct_gate_word()` を設定して親へ報告
3. 子 round0 非gate分岐（proceed 前）: `g_gate_modules` 時に fd3 の "G" ack を待つ
4. 親（rep 読み取り後, close(go_fd) 前, `#if DIRECT_FINIT_MODULE`）:
   `rep.gate_addr` が有効なら `stage_write(gate_addr, 0, "hd_gate")` でゼロ書き → "G" ack 送信
- run_late_load_script の旧 [hd] 診断ブロックは書き込み後の確認用に残置
- （修正）direct_gate_word の `g_child_data=data` は HOOKS_GATE 専用宣言のため削除

### APK SHA-256
`5772D54C4E49FD0D43C69F17F1C7A38DF3479557E0EF949C03428E64641281B7`

### 次回ログで確認すること
- `[hd] g_off=0x... perm7=N gword=0x... gval=M` → gate word 特定（子 round0）
- `[hd] zero gate_addr=0x...` → 親がゼロ書き実行
- `[hd] gate ack ok` → 子が ack 受信して続行
- `[load] direct finit_module=0 errno=0` ← **成功なら KSU ロード完了**
- 旧 [hd] ブロックの `after-auth m0/m16c` は参考（func_13b8 は元々通過）

### 次にやること（分岐）
- finit_module=0 → KernelSU ロード成功。`strip_cb` の `if(1||...)` を
  `if(cpucap & ARM64_CB_BIT)` に戻して再テスト、/sys/module/kernelsu 確認
- まだ EPERM → gate word ゼロ書きが効かない可能性:
  - gword のアドレス/offset 検証（gval が 0 でないか、ゼロ書き後に finit 前で再読み）
  - checksum 式が DPD2605 で異なる場合、func_1d08 を再 RE（g[perm7] が checksum 対象か）
  - 代替: g[8] を非0化（run_plant の値書き込み可否を確認）

---

## 2026-11-27 handoff 動作も plant がプール解放後で miss → 書き込みを release 前へ

### 実機ログ結果（APK 5772D54C... ）＝handoff は構造的に成功
```
[hd] g_off=0x140 perm7=4 gword=0xffffffeac1f2580c gval=1   ← gate word 特定成功
[mem] released 4095 spray sockets; kept winner=1074        ← ★プール解放
[hd] zero gate_addr=0xffffffeac1f25808
[+] stage hd_gate ... burst hit=0 ... theft=14313          ← plant 5回とも miss
[-] stage hd_gate exhausted retries
[hd] gate ack ok → finit_module=-1 errno=1（ゼロ書き未着弾のため当然）
```
- direct_gate_word は正常: g_off=0x140, perm7=4, gword=...580c, gval=1（=g[4]）
- 子→親 report・親の stage_write 呼び出し・ack・子続行、プロトコルは全て動作
- **plant が miss した原因（確認済み）**: `release_other_sockets`（spray プール解放）が
  私の hd_gate 書き込みより**前**に実行されていた（親コードの配置ミス）。
  plant は reclaim に spray プールを使うため、解放後は弾切れで burst hit=0

### 変更したファイルと理由
**`exploit/src/plant_core.inc`**
1. hd_gate のゼロ書き+「G」ack ブロックを **`release_other_sockets` の直前へ移動**
   （HOOKS_GATE の target 書き込みがプール生存中に行われるのと同じ位置関係）
2. run_late_load_script の [hd] 確認ログを `after-auth m0/m16c` →
   `after m0 / g140 / g148`（g[] の 8byte ワード）に変更。ゼロ書きの着弾確認用

### APK SHA-256
`BDDF65DFF46D7A7F63E81C45BA0B8CCCA91E47DF600623052564BBBB7385384F`

### 次回ログで確認すること
- `[hd] zero gate_addr=0x...` の直後 `stage hd_gate ... burst hit=1`（着弾）
- `[hd] after m0=0xdeadbeef g140=... g148=...` → g140 が 0 ならゼロ書き成功
- `[load] direct finit_module=0 errno=0` → **成功なら KSU ロード完了**

### 懸念（未確定・要検証）
- gword は `& ~7` で 8byte 境界（data+0x140 = g[0..7]）をゼロ化する。
  DPD2605 の func_1d08 checksum が g[0..4] 全ゼロで balanced のままだと破壊できない可能性。
  → g140 を 0 にして finit が通らなければ、target を **非境界 data+0x144（g[4..11]、
    g[0..3] を温存）**に変える案。plant は unaligned 書き込み可（selinux ...669 で実績）
- それでも不可なら func_1d08 の checksum 式を精密に再 RE、または g[8] 値書き込み

---

## 2026-11-27 gate write 着弾＆kallsyms 復活、しかし checksum は sum=0 で壊れず

### 実機ログ結果（APK BDDF65DF... ）★大きく前進
```
[hd] g_off=0x140 perm7=7 gword=...680f → zero gate_addr=...6808
[+] stage hd_gate ... burst hit=1   ← ★着弾成功（release 前移動が効いた）
...
[sym] ffffffd8bfdbb68c T security_locked_down   ← 非0（kallsyms 復活!）
[load] live _printk=0x... 全シンボル解決
[load] bound=225 live=225 missing=0   ← ★KO 完全バインド
[load] kptr_restrict=0
[hd] after m0=0xdeadbeef g140=0 g148=0x906000002010000   ← g[0..7]=0, g[8]=0
[load] direct finit_module=-1 errno=1   ← phlm は依然ブロック
hks-dfd: kh_in_ret=0, 158 / phlm num--=...child-load
```

### 判明した事実（確認済み）
1. **gate write は着弾**（g140=0）。release_other_sockets 前移動で plant が勝てた
2. **副作用で phksop（kallsyms秘匿）フックが無効化** → 全シンボル解決・missing=0・
   KO 完全バインド・kptr_restrict=0。KO ロード準備は完了
3. **phlm（load_module whitelist）は依然ブロック**。g[8]=0 のまま、func_1d08 が
   whitelist 経路へ（kh_in_ret=0）
4. **checksum 破壊の方法が誤り**: g[0..7] を全ゼロ化すると sum(g[0..4])=0 のまま
   → **valid（有効）→ enforce 継続**。HOOKS_GATE 本来の設計は g[] の **1バイトだけ**
   ゼロ化して sum を崩す（元の g[0..4] は個々に非0 で sum≡0 mod256）。
   `& ~7` 整列 + 8byte 書き込みで全部ゼロにしてしまったのが原因
5. run_plant は **値1 の書き込み不可**（timerqueue/rb_erase 原語、書けるのは 0 か
   カーネルポインタ）。g[8]=1 の値書き込みは不可

### 変更したファイルと理由
**`exploit/src/plant_core.inc`** direct_gate_word の target 変更
- 旧: `(data + off + perm7) & ~7` → 常に data+0x140（g[0..7] 全ゼロ、sum=0 で壊れず）
- 新: `data + off + 2`（g[2..9] をゼロ化）。**g0/g1 を温存**して sum=g0+g1(≠0)→invalid、
  かつ g9(def_on) を 0 化 → func_1d08 が fails open する想定
- direct_gate_word で g[0..13] 全14バイトをログ出力（値確認用）

### APK SHA-256
`2DF1BE66ED963D0A174DC5D2BE986DB04462177073598E769B3A2BD845625510`

### 次回ログで確認すること
- `[hd] g_off=0x140 g=XX..（14バイト）` → g0/g1 が非0 か、sum が 0 か確認
- `[hd] after m0=... g140=... g148=...` → g[2..9] がゼロ化されたか（g140 の下位は
  g0/g1 が残り、上位がゼロ）
- `[load] direct finit_module=0 errno=0` → **成功なら KernelSU ロード完了**

### 次にやること（分岐）
- finit=0 → 成功。`strip_cb` の `if(1||...)` を `if(cpucap&ARM64_CB_BIT)` に戻す
- まだブロック → g[] ログを見て:
  - g0+g1==0 なら別オフセット（最初の非0バイトを温存して以降をゼロ）
  - g9 が効く場合は g9 を確実にゼロ化する target
  - checksum 式自体が別なら func_1d08 を精密に再 RE
- kallsyms が使えるので、代替として **kprobe unhook**（load_module kprobe の
  pre_handler をゼロ化、HOOKS_GATE leak_hook_targets 方式）も選択肢に浮上

---

## 2026-11-27 g[] 全値判明 → checksum 方式は袋小路、kprobe unhook へ方針転換

### 実機ログ結果（APK 2DF1BE66... ）＝決定的
```
[hd] g_off=0x140 g=0000000000000000000001020000   ← g[0..9]=0, g[10]=1, g[11]=2
[hd] zero gate_addr=0xffffffd8bc61680a → stage hd_gate burst hit=1（着弾も無効）
[load] bound=225 missing=0 / kptr_restrict=0   ← KO 完全バインド・kallsyms 復活
[hd] after m0=0xdeadbeef g140=0 g148=0x906000002010000
[load] direct finit_module=-1 errno=1   ← phlm 依然ブロック
hks-dfd: kh_in_ret=0, 158 / phlm num--=...child-load
```

### 判明した事実（確認済み）＝checksum 方式の否定
- **g[0..9] は元々すべて 0**（g[10]=1, g[11]=2 のみ非0）
- → sum(g[0..4])=0 は最初から成立。ゼロ書きで崩せる非0の checksum バイトが無い
  （「個々は非0で sum≡0」という前提が誤りだった）
- func_1d08 は g[8]=0 を返す → whitelist 経路 → block。**g[8] を非0 にする手段なし**
  （run_plant は timerqueue 原語で 0/ポインタしか書けず、値1 書き込み不可）
- 今回の data+0x142（g[2..9]）ゼロ書きは既に0のバイトを0にしただけで**完全に無効**
- **結論: g[]/func_1d08 の checksum fail-open 経路は DPD2605 では使えない**

### ただし到達した良い状態（確認済み）
- `bound=225 live=225 missing=0`：KSU KO は全シンボル解決・完全バインド済み
- kptr_restrict=0、kallsyms 動作（`[sym]` 非0、`register_kprobe=0x...` 等が解決可能）
- 残る唯一のブロッカー = **whitelist（func_32e4, state98, kh_in_ret=0, hook 158）**
  - `.data+0x6d8` の 0xCAFEBABE リストを二分探索し `[current_task+0x720]` を照合
  - child-load が未登録 → 0 → block

### 次の方針：kprobe unhook（kallsyms が効く今が好機）
- hooks_defend は **単一 kprobe**（register_kprobe 1回）。この kprobe を無効化すれば
  phlm 含む全ブロックが消える
- 既存 HOOKS_GATE の `leak_hook_targets`（plant_core.inc 2298）が proven な手法:
  - ksym_collect で load_module / kprobe_table / module_notify_list 等を解決（kallsyms 必要）
  - kprobe_table を辿り hooks_defend の kprobe を特定
  - pre_handler / hlist next 等の「ゼロ書きスロット」を親へ報告 → 親が run_plant でゼロ化
- **kallsyms が今は動く**ので K61821X でも実行可能。round0 handoff に組み込む
  （現在の gate-word handoff と同じ経路で、gate_addr の代わりに kprobe unhook スロットを報告）

### 実装メモ
- gate-word 書き込み（direct_gate_word → hd_gate）は無効と判明したが、
  kallsyms を有効化している副作用がある可能性（要確認）。まず残置
- struct kprobe (6.18): pre_handler は kprobe+0x40。register_kprobe の引数=kprobe 構造体は
  hooks_defend の .data..ro_after_init+0x2b8 付近（init 逆アセンブルで確認済み）。
  ただし ro_after_init は RO → plant 書き込みが fault する恐れ。
  **kprobe_table の hlist next（カーネル .data, 書き込み可）を unlink する方が安全**
- leak_hook_targets を K61821X で使えるようガード拡大 + round0 で呼ぶ改修が必要

### 懸念
- leak_hook_targets は g_hook_syms（親から argv/pipe）or ksym_collect に依存。
  K61821X では ksym_collect（kallsyms）経由になる。round0 時点で kallsyms が
  効いているか要確認（bind は後段で missing=0 だが round0 の kptr_restrict 状態次第）

---

## 2026-11-27 kprobe unhook 実装（load_module kprobe の pre_handler をゼロ化）

### 方針
whitelist（func_32e4）を正攻法で突破できない（g[8]=0 固定、値書き込み不可）ため、
**hooks_defend の単一 kprobe 自体を無効化**する。pre_handler を NULL にすれば kprobe は
発火しても何もせず load_module が通る。kallsyms が handoff ビルドで動作しているので
load_module / kprobe_table を解決して kprobe_table から kprobe を特定できる。

### 変更したファイルと理由
**`exploit/src/plant_core.inc`**（DIRECT_FINIT_MODULE, 共有ブロック内）
1. `dkt_ksym()`：/proc/kallsyms から 1 シンボル解決（write_str 非依存の自己完結版。
   ksym_collect は HOOKS_GATE 専用のため流用せず）
2. `dkt_find_kprobe(rep)`：
   - load_module / kprobe_table を解決（round0 で kptr_restrict=0 前提）
   - `bucket = (lm * 0x61C8864680B583EB) >> 58` でハッシュ → kprobe_table[bucket] を辿り
     `kprobe.addr(+0x28)==load_module` のノードを特定
   - node+0x40（pre_handler）と集約リスト各 entry+0x30 を rep.targets に報告
3. 子 round0：direct_gate_word に続けて `dkt_find_kprobe(&rep)` を呼ぶ
4. 親：rep.gate_addr に加え **rep.targets[] 各スロットを stage_write でゼロ化**
   （release_other_sockets 前、プール生存中）。その後 "G" ack

### struct kprobe オフセット（6.18）
addr=+0x28, list=+0x10, pre_handler=+0x40（集約 entry=&kprobe->list なので entry+0x30）

### APK SHA-256
`8ED095050DBEA9A834B2619BA5185748BEAF2258E4129A992DC7542CE1964794`

### 次回ログで確認すること
- `[kp] load_module=0x... kprobe_table=0x...` → round0 で kallsyms が効くか
  （0 なら `kallsyms unavailable in round0` → タイミング変更が必要）
- `[kp] bucket=N node=0x...` → kprobe 特定成功か
- `[kp] node addr=... pre=... list.next=...` → 単一/集約の判別、node が
  モジュール領域(0xffffffd8bc..)か kmalloc(0xffffff8x..)か
- `[hd] zero kprobe pre=0x...` → 親がゼロ化実行
- `[load] direct finit_module=0 errno=0` → **成功なら KernelSU ロード完了**
- 途中で再起動 → pre_handler が RO(ro_after_init) にあり plant 書き込みが fault した可能性
  → kprobe_table 側 unlink か別手段へ

### 懸念・リスク
- node が hooks_defend の .data..ro_after_init（RO）内だと pre_handler ゼロ化が fault→panic。
  ただしモジュール .data への書き込みは実績あり（gate word 着弾）。ro_after_init の
  保護次第。node アドレスのログで領域を判別可能
- round0 の kallsyms 可用性（kptr_restrict=0 でも phksop 次第）。unavailable なら
  gate-word 書き込み後の再 handoff ラウンドが必要になる

---

## 2026-11-27 ★kprobe unhook 成功＝hooks_defend 突破、残るは ENOEXEC（元の課題）

### 実機ログ結果（APK 8ED09505... ）★ブレイクスルー
```
[kp] load_module=0xffffffd8bff669e4 kprobe_table=0xffffffd8c2370e40
[kp] bucket=54 node=0xffffff88a6135580   ← 集約 kprobe（kmalloc=書き込み可）
[kp] node addr=0xffffffd8bff669e4 pre=0xffffffd8bffb0248 list.next=0xffffffd8bc616350
[kp] aggr entry=0xffffffd8bc616350 pre=0xffffffd8bffb144c
[kp] aggr entry=0xffffffd8bc6162d8 pre=0xffffffd8bc4d6144
[kp] kprobe targets=3
[hd] zero kprobe pre=0xffffff88a61355c0 / ...bc616380 / ...bc616308  ← 3個全て着弾
[load] direct finit_module=-1 errno=8   ← ★EPERM(1)→ENOEXEC(8) に変化
```

### 判明した事実（確認済み）＝hooks_defend 完全突破
1. **round0 で kallsyms 動作**（load_module/kprobe_table 解決成功）
2. load_module の kprobe は **集約 kprobe**（node=0xffffff88...=kmalloc, 書き込み可）＋
   集約リスト 2 エントリ（hooks_defend .data 0xffffffd8bc616xxx 内, これも書き込み可）
3. pre_handler 3個（集約本体 node+0x40, 各 entry+0x30）を全てゼロ化成功
4. **dmesg から `hks-dfd: kh_in_ret=0, 158` / `phlm num--` が消滅** → kprobe 無効化成功
5. errno が **1(EPERM/whitelist) → 8(ENOEXEC)** に変化
   → hooks_defend のロードブロックは完全に消え、**元の apply_alternatives ENOEXEC** に到達
   （AGENTS.md「次の焦点」= apply_alternatives_module / .altinstructions の課題）

**→ 長い hooks_defend 攻略（gate/checksum/whitelist）は kprobe unhook で決着。**
sysfs 認証(RSA)も func_1d08 checksum も不要で、kprobe pre_handler ゼロ化が最短だった。

### 変更したファイルと理由
**`exploit/src/t66127_binder.inc`** strip_cb_alternatives
- 診断用の `if (1 || (cpucap & ARM64_CB_BIT))`（全 alternatives 除去）を
  `if (cpucap & ARM64_CB_BIT)`（CB エントリのみ除去）に戻す
- kprobe 無効化で finit_module が実ローダに到達したので、本来の CB-only strip で
  ENOEXEC が解けるか確認

### APK SHA-256
`0B1B601D66431ECA5D64C173CCC4D11BF49724278DC61072DAA9C64CBE97271A`

### 次回ログで確認すること
- `[load] strip_cb_alternatives: stripped=125 kept=246`（CB のみ=125 の想定）
- `[load] direct finit_module=0 errno=0` → **成功なら KernelSU ロード完了**
- まだ errno=8 → apply_alternatives_module 以外の ENOEXEC 要因:
  - dmesg で module loader のエラー行を確認
  - relocation / section 整合、modversions、vermagic
  - strip_cb の rela 再計算が正しいか

### 次にやること（hooks_defend は完了、ENOEXEC 攻略へ）
- finit=0 → /sys/module/kernelsu 確認、KernelSU manager 動作確認
- errno=8 継続 → AGENTS.md「次の焦点」に従い apply_alternatives_module の検査を特定
  （dmesg の module load 失敗行、または 6.18.21 の __apply_alternatives 実装と突合）

---

## 2026-11-27 CB-only strip でも ENOEXEC 継続 → dmesg をフィルタして原因特定へ

### 実機ログ結果（APK 0B1B601D... ）
- `[kp] pre=0 ... targets=0`：前回ゼロ化した kprobe が未再起動で**無効のまま維持**
  （hooks_defend 突破は永続。今回は再ゼロ化不要）
- `strip_cb_alternatives: stripped=125 kept=246`：CB のみ除去に戻った
- `bound=375646 missing=0`：KO 完全バインド
- `[load] direct finit_module=-1 errno=8`：**ENOEXEC が継続**

### 判明した事実
- **alternatives の除去方法は ENOEXEC の原因ではない**
  （全除去 stripped=371 でも、CB のみ stripped=125 でも同じ errno=8）
- ENOEXEC の具体的理由がカーネルログにあるはずだが、`dmesg tail` が
  バッテリー/vfcs ログで埋まって module loader のエラー行が見えない

### 変更したファイルと理由
**`exploit/src/plant_core.inc`**（DIRECT_FINIT_MODULE の dmesg 取得, line ~3781）
- `[load] mod=` の後に **フィルタ付き dmesg** を追加:
  `grep -iE 'module|alternat|reloc|ksu|kernelsu|vermagic|invalid|unsupported|
   unknown symbol|ENOEXEC|section|apply_|frob|...'` ＋ バッテリー/hks ノイズ除外
- 既存の plain tail も残置
- 注意: 最初 line 3396 の dmesg ブロックを編集したが、そこは HOOKS_GATE 側で
  K61821X では未コンパイルだった。DIRECT のブロックは line ~3781（`[load] mod=` の直後）

### ★ビルドの罠（確認済み・重要）
- **cc クレートは include ファイル（plant_core.inc / t66127_binder.inc）の変更を
  追跡しない**。plant_core.inc だけ編集して `cargo build` しても C が再コンパイルされず、
  APK が前回と同一ハッシュになる（Compiling が出ても cc がキャッシュ）
- 回避: コンパイル対象の `.c`（exploit/src/K61821X_plant.c）を touch してから build
  ```powershell
  (Get-Item ..\src\K61821X_plant.c).LastWriteTime = Get-Date
  ```
  バイナリに変更が入ったか `Select-String -Path kplant -Pattern "<新文字列>"` で必ず確認

### APK SHA-256
`01A67F0C0C9674D6D4AB4F0196DB52A5614AC55882953A4592B630337B81D473`

### 次回ログで確認すること
- `[load] dmesg module lines:` 以降に出る module loader のエラー行
  （例: `module: X: Unknown rela relocation`, `apply_alternatives`,
   `section ... invalid`, `disagrees about version` 等）→ ENOEXEC の真因特定
- それを基に apply_alternatives / relocation / section 整合のどれかに対処

---

## 2026-11-27 dmesg filter が vwnld に埋もれた → finit 直後スナップショットに変更

### 実機ログ結果（APK 01A67F0C... ）
- `[load] dmesg module lines:` が **vwnld の `module_id=2` スパムで埋まった**
  （毎秒数行。filter の "module" キーワードにマッチ）
- finit 直後(~1557s)に出たはずの loader エラーが、grep 実行時(~1578s)には
  tail -n 60 から押し出され見えず
- module loader の実エラー行は**観測できず**（ENOEXEC=8 は継続）

### 変更したファイルと理由
**`exploit/src/plant_core.inc`**（DIRECT, finit_module 呼び出し直後 line ~3680）
- finit の errno ログ直後に **即時 dmesg スナップショット**を追加:
  `grep -iE 'kernelsu|ksu_|apply_alt|__apply|alt_instr|alternative|reloc|
   frob|elf|vermagic|unknown symbol|unsupported|disagrees|section|sh_|
   out of range|Invalid|bad '` ＋ `grep -ivE 'vwnld|module_id|VINTF|hks-dfd|phlm'`
  → loader がモジュール名付きで出す失敗理由を、埋もれる前に捕捉
- `[load] finit dmesg snap:` として出力

### APK SHA-256
`B9113EFD3E6DBD32E0A91516D276AE8C34C4FD2330A70A275A5FD96A57277AF8`

### 次回ログで確認すること
- `[load] finit dmesg snap:` 以降の行 → ENOEXEC の真因
  - 何も出ない場合：loader は printk せず silent に ENOEXEC を返している
    → apply_alternatives_module の CB チェック（arm64, core_kernel_text 失敗）か
      module_frob_arch_sections / elf_validity 等の無言 return が濃厚
    → 次は strip_cb の rela 再計算検証、または alt_cb を core kernel の
      alt_cb_patch_nops に向け直す（CB を消さず callback を有効アドレスにする）案
  - 何か出た場合：その行に従って対処

---

## 2026-11-27 ENOEXEC は apply_alternatives が原因でないと確定 → in-process kmsg scan

### 実機ログ結果（APK B9113EFD... ）
- `[load] finit dmesg snap:` に **module loader のエラー行は一切なし**
  （CAM_WARN / vfcs のノイズのみ）
- strip_cb は section サイズ更新も leftover ゼロ化も正しい（t66127_binder.inc 243-252）

### 判明した事実（重要）
- **ENOEXEC は apply_alternatives_module が原因ではない**:
  - 前々回 strip ALL（stripped=371, kept=0 → .altinstructions 実質空）でも errno=8
  - 適用すべき alternatives が 0 でも落ちる＝alternatives 以外の silent チェック
- loader は printk せず silent に ENOEXEC を返している（または printk が
  ring buffer 上書きで消えている）
- 候補: ELF validity / symbol（simplify_symbols の Unknown symbol, ただし printk 有）/
  relocation（apply_relocate_add, printk 有）/ module struct / section layout。
  bind_symbols が事前解決して loader の symbol 解決を skip させている可能性あり

### 変更したファイルと理由
**`exploit/src/plant_core.inc`**（DIRECT, finit 呼び出し直後）
- shell の `dmesg|grep`（fork 遅延でログが流れる）を廃止し、
  **finit 直後に in-process で `syslog(3)=READ_ALL`** して ring buffer を即スキャン
- kernelsu/apply_alt/alternative/reloc/Unknown symbol/unsupported/out of range/
  disagrees/ELF/frob/vermagic/section 等を抽出、vwnld/module_id/VINTF 除外
- `[load] finit kmsg scan (n=N):` → `[km] <行>` で出力

### ★ビルド注意（再掲）
cc クレートは include 変更を追跡しない。`.c`（K61821X_plant.c）を touch してから
build し、新文字列の有無で反映を必ず確認する

### APK SHA-256
`F476FDBDB163339E725209CE2AE45E5220907ED85DA8D77F649EE33156C3CDDE`

### 次回ログで確認すること
- `[load] finit kmsg scan (n=N):` の n（読めたバイト数）
- `[km] ...` 行 → ここに loader の失敗理由が出れば真因確定
  - `Unknown symbol` → bind_symbols が非 export シンボルを解決しており loader が再解決で落ちる
  - `relocation out of range` / `unsupported` → relocation 問題
  - 何も出ない → printk 自体が無い silent パス。strip 以外の KO 改変
    （replace_vermagic / bind_symbols の事前解決）を切り分ける

---

## 2026-11-27 ENOEXEC は完全に silent と確定（ring buffer 全読でも printk 無し）

### 実機ログ結果（APK F476FDBD... ）＝決定的
- `[load] finit kmsg scan (n=261839):` → ring buffer を**全部（約256KB）読んだ**が
  `[km]` 行は**ゼロ**。module loader の printk は**一切存在しない**
- errno=8（ENOEXEC = Exec format error）が継続

### 確定した事実
1. ENOEXEC は **apply_alternatives ではない**（全 strip でも発生, 既出）
2. **printk を一切出さない silent ENOEXEC**
3. → `errno=8` は **ELF 妥当性チェック（load_module 冒頭の `elf_validity_cache_copy` /
   `elf_validity_check` 系）**が改変後の KO を不正と判定している線が最有力
   （この系統の多くは pr_err を出さず -ENOEXEC を返す）
4. 疑わしい改変（pipeline: extract→bind_symbols→strip_cb→replace_vermagic→strip_sig）:
   - **bind_symbols の事前解決**（symtab の st_shndx/st_value を書き換えている可能性）
     → ELF validity が想定外の symbol 状態を reject
   - **strip_cb のセクション縮小**（sh_size 変更）→ sh_offset/隣接や rela 整合の検査に抵触
   - replace_vermagic / strip_sig（可能性低）

### 次にやること（ENOEXEC 切り分け = 次セッションの目的）
- **pipeline のステージを1つずつ無効化して errno の変化を見る**（bisect）:
  - strip_cb を完全スキップ（strip 0）→ errno が変わるか
  - bind_symbols の事前解決を無効化し loader に解決させる → `Unknown symbol` printk が
    出れば「非 export シンボル」問題と確定（silent でなくなる）
- もしくは **finit 直前に KO の ELF 構造をダンプ**（e_shnum/e_shoff と各 section の
  type/offset/size/link/info）して、6.18 の elf_validity ルールとオフライン突合
- 6.18.21 の `kernel/module/main.c` `elf_validity_cache_copy` の検査項目を
  boot.img 逆アセンブル等で確認し、どの検査で -ENOEXEC になるか特定

### この時点の総括
- **hooks_defend 攻略は完了**（kprobe pre_handler ゼロ化で EPERM→ENOEXEC）
- 残るは元からの ENOEXEC（KO と 6.18.21 loader の ELF 整合）＝プロジェクト本来の課題
- 診断基盤は整備済み（finit 直後 in-process kmsg scan, filter dmesg, build touch 手順）

---

## 2026-11-27 bind_symbols 切り分け（事前解決の symtab 書き換えを無効化）

### 目的
silent ENOEXEC が bind_symbols の **SHN_ABS 事前解決**（symtab 改変）由来か切り分ける。
- bind_symbols は UNDEF シンボルを `st_shndx=SHN_ABS` + `st_value=addr` に書き換えて
  loader の自前解決を skip させている（t66127_binder.inc 283-312）
- 書き換えを無効化すればシンボルは UNDEF のまま → loader が ksymtab で解決 →
  非 export シンボルがあれば `Unknown symbol X` を printk するはず

### 変更したファイルと理由（★診断専用・要revert）
1. **`exploit/src/t66127_binder.inc`** bind_symbols
   - GATE 経路・live 経路の `s->st_shndx=SHN_ABS; s->st_value=...` を
     `#ifndef BIND_NO_WRITE ... #endif` でガード（bound++ のカウントとログは維持）
2. **`exploit/src/K61821X_plant.c`**
   - `#define BIND_NO_WRITE 1` を追加（この切り分けビルド限定。結果確認後に削除）

### APK SHA-256
`1E21F00FA966C8BFDA7050AB502E4D5FFDCA9928372987740BC62A37836941D9`

### 次回ログで確認すること（切り分けの判定）
- `[load] finit kmsg scan` / `[km]` に **`Unknown symbol <name>`** が出る
  → loader は symbol 解決まで到達。silent ENOEXEC は **SHN_ABS 事前解決が原因**と確定
  → 対策: 事前解決を loader と両立する形に（ABS でなく別方式）、または非 export
    シンボルだけ ABS にして export 済みは UNDEF のまま loader に任せる 等
- **まだ silent（[km] 何も出ない）な errno=8**
  → 失敗は symbol 解決より前（純粋な ELF validity / section 整合）。bind は無関係
  → 次は strip_cb スキップ or ELF 構造ダンプで validity を追う
- `missing` 数が増える/`live` が出る（ログ上は従来通り。ELF は未改変）

### revert 手順（結果確認後）
- `K61821X_plant.c` の `#define BIND_NO_WRITE 1` を削除
- （t66127_binder.inc の #ifndef ガードは残して可。BIND_NO_WRITE 未定義なら従来動作）

---

## 2026-11-27 bind 切り分け結果＝原因は symbol 解決前の ELF validity → section ダンプ

### 実機ログ結果（APK 1E21F00F, BIND_NO_WRITE 有効）＝決定的
- シンボルを UNDEF のまま（事前解決せず）にしても:
  - `[km]` 行なし、**`Unknown symbol` printk なし**
  - `finit_module=-1 errno=8`（silent ENOEXEC 継続）
- loader が simplify_symbols まで到達していれば、KSU の多数の非 export シンボルで
  `Unknown symbol` が必ず printk されるはず → **出ない＝失敗は symbol 解決より前**

### 確定した事実
- **bind_symbols は原因ではない**（SHN_ABS 事前解決の有無で同じ silent ENOEXEC）
- ENOEXEC は **load_module 冒頭の ELF validity / section 検査**（symbol 解決の前段）で発生
- → `elf_validity_cache_copy` / `rewrite_section_headers` / `layout` のどれかが
  改変後 KO（または KO 本体）を無言で不正判定

### 変更したファイルと理由
1. **`exploit/src/K61821X_plant.c`**: `BIND_NO_WRITE` を削除（revert, 結果コメント化）
2. **`exploit/src/plant_core.inc`**（pre_finit 直後, kb/kl）:
   - 最終 KO の **ELF section headers をダンプ**（`[elf]` 行: idx/type/flags/offset/
     size/link/info/addralign/entsize/name と etype/shnum/shoff/shstrndx/entsize）
   - silent な early-validity 失敗をオフラインで 6.18 ルールと突合するため

### APK SHA-256
`EAA8874F6768D89433E311E3207844812E8B206C3444102F40FA177079FD784F`

### 次回ログで確認すること（`[elf]` 行）
- `[elf] etype=` → ET_REL(1) か
- 各 section の sh_offset+sh_size が len 内か、sh_link/sh_info が範囲内か
- SHT_RELA セクションの sh_link=symtab, sh_info=対象 section が妥当か
- strip_cb で縮めた .altinstructions / .rela.altinstructions の sh_size/offset 整合
- __versions / .modinfo / .gnu.linkonce.this_module の有無と整合
- 6.18.21 の kernel/module/main.c elf_validity_cache_copy の各検査と突合して
  どの検査で -ENOEXEC になるか特定 → 該当セクションを修正

---

## 2026-11-27 ELF section ダンプ取得 → .modinfo 末尾再配置を疑い replace_vermagic skip

### 実機ログ結果（APK EAA8874F, `[elf]` 行）
- `etype=1(ET_REL) shnum=59 shoff=0x5ab60 shstrndx=55 entsz=64`、len=375646=0x5BB5E
- 全 .rela セクション: sh_link=54(.symtab), sh_info=対象セクションで妥当
- strip 後サイズ整合: .altinstructions sz=0xb88(246×12), .rela.altinstructions sz=0x2e20(492×24) ✓
- 各 sh_offset+sh_size ≤ len で OOB なし、重なりも無し（手検では構造的に妥当）
- 気づき: **`.modinfo`(sec28) off=0x5ba20 = SHT(0x5ab60)+59×64 の直後＝ファイル末尾**
  → `replace_vermagic` が .modinfo を末尾へ再配置した結果
- 非標準: sec35 `.llvm_addrsig` t=0x6FFF4C03 fl=SHF_EXCLUDE、sec57/58 `.BTF`/`.BTF.base`
  （6.18.32 由来。通常 loader は無視）

### 仮説
`replace_vermagic` の .modinfo 末尾再配置が 6.18 の ELF validity 検査に抵触。
しかも finit flags=3 は **IGNORE_VERMAGIC** を含むので vermagic 置換は不要。

### 変更したファイルと理由（★診断専用・要revert）
1. **`exploit/src/t66127_binder.inc`** replace_vermagic 冒頭に
   `#ifdef VERMAGIC_SKIP return 0; #endif`（.modinfo を原位置のまま no-op）
2. **`exploit/src/K61821X_plant.c`**: `#define VERMAGIC_SKIP 1`（この切り分け限定）

### APK SHA-256
`A000973E788146F81191AD77527D463DA8CB2FD7EDDCBD9F562F739BDCE91A56`

### 次回ログで確認すること
- `[load] vermagic -> ...` が出ない（skip された）
- `[elf] 28 ... .modinfo` の off が原位置（末尾でない）に戻る
- `[load] direct finit_module=` の errno:
  - **0 になった** → .modinfo 再配置が原因。replace_vermagic を使わない運用へ恒久化
  - **8 のまま** → .modinfo 再配置は無関係。次は strip_cb skip や
    boot.img から 6.18.21 load_module/elf_validity を逆アセンブルして検査特定
  - errno=22(EINVAL) 等に変化 → vermagic 不一致を別経路で検査（flags 見直し）

### revert 手順
- `K61821X_plant.c` の `#define VERMAGIC_SKIP 1` を削除（結果次第で恒久 skip 判断）

---

## 2026-11-28 vermagic も無関係 → ENOEXEC は KO本体 vs 6.18.21 loader の非互換と確定

### 実機ログ結果（APK A000973E, VERMAGIC_SKIP）
- `[load] vermagic -> ...` が消え、`.modinfo` が原位置(off=0x233d8)に戻った
- それでも `finit_module=-1 errno=8`（silent ENOEXEC 継続、bound=375328）

### ★確定した結論（切り分け完了）
- **bind_symbols / strip_cb / replace_vermagic すべて ENOEXEC の原因ではない**:
  - bind：UNDEF のままでも Unknown symbol printk 無しの silent ENOEXEC（symbol 解決前）
  - replace_vermagic：skip しても errno=8（.modinfo 再配置は無関係）
  - strip_cb：対処対象の apply_alternatives は module_finalize（symbol 解決・reloc の後）。
    今回の失敗は symbol 解決**前**なので strip_cb も論理的に無関係
- → **KO 本体（6.18.32/android17-6.18 ビルド）の ELF 構造を、6.18.21 loader が
  load_module 冒頭の early validity 検査で弾いている**（KO と loader の非互換）

### ELF ダンプ上の非互換候補（6.18.32 新しめ, 6.18.21 loader に無い検査の疑い）
- sec57 `.BTF` / sec58 `.BTF.base`（**分割BTF**＝2024+ の新機能）
- sec47-49 `__versions`(sz0) / `__version_ext_crcs`(sz0) / `__version_ext_names`(sz1)
  （**拡張 modversions**。6.18.21 の `elf_validity` が別扱いの可能性）
- sec15-20 `.hyp.*`（pKVM, 全 sz0, al=4096）
- sec35 `.llvm_addrsig` t=0x6FFF4C03 fl=SHF_EXCLUDE（通常 loader は無視）

### 変更したファイルと理由
- **`K61821X_plant.c`**: `VERMAGIC_SKIP` を削除（revert, 結果コメント化）
- ELF ダンプ診断（plant_core.inc `[elf]`）と finit 直後 kmsg scan は残置（継続診断用）

### 次にやること（次セッションの目的 = ENOEXEC の真因特定）
1. **boot.img から 6.18.21 カーネルを抽出して `load_module` /
   `elf_validity_cache_copy` を逆アセンブル**し、どの section 検査で -ENOEXEC に
   なるか特定（唯一の確実な方法）。boot.img は手元にあり
2. もしくは **疑わしい新セクションを strip して切り分け**（安価）:
   - `.BTF` + `.BTF.base` を SHT_NULL 化 or sh_size=0 にして errno 変化を見る
   - 次に `__version_ext_crcs/names` を無効化
   - どれかで errno が変われば、その section が原因と特定 → 恒久対処
3. 真因が分かれば、KO の該当セクションを 6.18.21 互換に書き換え or 除去する
   処理を t66127_binder.inc に追加

### この時点の到達点（総括）
- hooks_defend 攻略＝完了（kprobe pre_handler ゼロ化）
- ENOEXEC＝KO本体 vs 6.18.21 loader の ELF 非互換まで切り分け完了。原因 section の
  特定が次の一手（新しめセクションの strip 切り分け、またはカーネル逆アセンブル）

---

## 2026-11-28 新しめセクションを一括 null 化して切り分け

### 方針（device flash 削減）
不要な新セクションを一括で SHT_NULL 化し1回で判定。通れば原因確定＋対処、ダメなら
core セクションなのでカーネル逆アセンブルへ。boot.img からカーネル抽出済み
（scratchpad/kernel.img, raw arm64 Image, MZ EFI stub, kernel_size=0x2933a00）。

### 変更したファイルと理由
**`exploit/src/t66127_binder.inc`**: `null_elf_sections()` 追加（.BTF/.BTF.base/
`__version_ext_crcs`/`__version_ext_names`/.llvm_addrsig を SHT_NULL 化。どれも
モジュール動作に不要。これらを参照する .rela は無いので安全）
**`exploit/src/plant_core.inc`**: pipeline に `!null_elf_sections(buf,len)` を
strip_cb の後に追加（両サイト）

### APK SHA-256
`67EE7E268ACC50604F92561AD8AADF969D7D9B8866C2CAACFB489DCE411DEEB8`

### 次回ログ（必要行のみ）
`[load] null_sections: nulled=N`（5 期待）, `[elf] ...`（対象が t=0 になったか）,
`direct finit_module=` の errno:
- **0 → 成功**：これらの新セクションが原因。恒久対処完了
- **8 継続 → core セクション/検査が原因**。scratchpad/kernel.img を llvm-objdump で
  load_module/elf_validity 逆アセンブルして特定（flash 不要の決定打）

## 2026-11-28 round1(5 sections null)→errno=8継続 / round2 で範囲拡大
- round1: .BTF/.BTF.base/__version_ext_*/.llvm_addrsig を null 化 → nulled=5 だが errno=8。
  これらは原因でない。
- カーネル逆アセンブル準備: kernel.img の module loader validity 文字列は
  "Invalid ELF section header overflow"@0x194440c, "empty symbol string table"@0x1944433,
  "symbol string table missing leading NUL"@0x1944450 の3つのみ（他の validity 検査は
  **printk 無し**で -ENOEXEC を返す＝今回の silent 失敗と整合）。ADRP+ADD の素朴な
  XREF では該当関数を特定できず（lo12 不一致 or ADR/LDR 経由）。kallsyms パース or
  より丁寧な逆アセンブルが必要。
- round2（APK C8A45576...）: null 対象を拡大
  （.hyp.* 6個 + .note.gnu.property + .codetag.alloc_tags + .rela.codetag.alloc_tags）。
  通れば原因群を特定（後で個別 bisect）、ダメなら kernel 逆アセンブルへ。
  確認: `null_sections: nulled=N`（期待 14 前後）, `direct finit_module= errno=`

## 2026-11-28 round2(nulled=14)→errno=8継続。kernel逆アセンブルへ
- round2 結果: null_sections nulled=14（.hyp.*/.note.gnu.property/.codetag.alloc_tags/.rela 含む
  全14セクション null 化）でも **errno=8 継続**。セクション潰しは完全に打ち止め。
  → 原因は残すしかないコアセクション検査、or vivo 独自の load_module チェック（silent -ENOEXEC）。
- kernel.img（scratchpad bba78dc3、raw arm64 Image 43MB）の kallsyms 解析（確認済み）:
  - text link base = **0xffffffc080000000**（relative_base @file 0x18b2da8）
  - kallsyms_offsets @file 0x1826948（u32昇順, 143640件, v0=0, vlast=0x29fbd40）
    → addr[i] = 0xffffffc080000000 + offsets[i]。file_off = VA - 0xffffffc080000000。
  - token_table @0x18263b0, token_index @0x1826748。
  - ※ names のトークン復号が未解決（マージされる）。名前からのアドレス引きは保留。
- 次の一手（名前復号を回避）: 端末ログ `[kp] load_module=<runtime VA>` と slide から
  link-time VA を出し、file_off 直変換で load_module を逆アセンブル → silent -ENOEXEC 経路特定。
  scratchpad: kall.py/kall2.py（kallsyms パーサ）, syms.pkl。

## 2026-11-28 kernel逆アセンブルで silent -ENOEXEC 経路を特定（大進展）
確認済み（capstone でローカル逆アセンブル。scratchpad: dz.py, silent.py, kall*.py）:
- load_module 実行時VA=0xffffffd8bff669e4, slide=0x183fa00000
  → link VA=0xffffffc0805669e4, file_off=0x5669e4（text base 0xffffffc080000000）。
- printk = 0xffffffc0800c896c（pr_err 判定基準）。
- 端末ログ `[load] mod=0` + dmesg module 行にローダ由来 print 無し＝**完全 silent 確定**
  （ただしリングバッファは finit 後に溢れており print 消失の可能性も残る）。
- load_module 配下の silent -ENOEXEC サイト（printk 非支配、depth<=4 網羅）:
  * apply_relocate_add 0xffffffc080450a9c → module_emit_plt_entry(0x451d20) が PLT 満杯で
    NULL を返す経路 0x451268。だが直前に `brk #0x800`(BUG)。ログは child clean exit＝BUG不発
    →**この経路は不発**。
  * module_finalize 0xffffffc08045129c の find_sec 経路（0x4516fc=".hyp.reloc"無し,
    0x451778=".hyp.bss"無し）。だが hyp 処理は **".hyp.text" の sh_size==0 ならスキップ**
    (0x4513f4 cbz)。KernelSU は pKVM モジュールでなく .hyp.text は空（round2 ELF: sz=0）
    →**D-hyp は不発**。
  * __apply_alternatives 0xffffffc0804477c8 の 0x447a10。**vivo 独自検査**：モジュールの
    CB(ARM64_CB bit15) alternative に対し `bl 0x3c76c4(=is_kernel_text, x8=0xffffffc080010000)`
    でコールバックが kernel text 内か検査し、モジュール内アドレス=範囲外なら silent -ENOEXEC。
    重要: `and w9,cpufeature,#0x7fff; cmp w9,#0x8b; b.hi skip`（0x447868）＝cap下位15bitが
    0x8b(139)超なら CB検査に到達せずエントリごとスキップ。
    exploit の strip_cb_alternatives は CB を全除去（ELF: .altinstr 246, .rela 492 に圧縮済）
    → 構造上は CB 残存しないはず。
  * load_module 自体の silent -8: 0x567220(vermagic get_modinfo), 0x567298, 0x568e54,
    0x5675f8(brk=BUG除外)。ただし load_module のエラー変数 x26 は投機設定が多く、
    静的な「-8 set=return」判定は不正確。
- AGENTS.md の apply_alternatives_module 仮説は方向性正しい（CB検査を発見）。
- 現状の謎: 静的には全候補が「通るはず」なのに errno=8 継続。要因は
  (a) strip が CB を取りこぼし/エントリ破損、(b) 静的モデル外の -8 経路、のいずれか。

### 次の一手（確定診断・要ビルド&フラッシュ）
候補 silent -8 命令アドレス（SLID = addr+slide）に tracefs kprobe を仕掛け、finit 実行後に
trace を読んでどれが発火したか特定する。候補:
  __apply_alternatives 0x447a10 / module_finalize 0x451698,0x4516fc,0x451778 /
  load_module 0x567220,0x567298,0x568e54 / apply_relocate_add 0x451268。
hooks_defend kprobe は disarm 済なので自前 kprobe は動く。child の rd_u64 と同じ
tracefs 機構を流用。発火した1つが真因 → そのセクション/検査を修正。

## 2026-11-28 診断ビルド（APK 259AA7AA...）
kprobe より先に、finit が読む最終バイト列の ELF 実態をログする `diag_ko_elf` を追加
（t66127_binder.inc）。finit 直前（plant_core.inc, kb/kl 読込直後）で呼ぶ。出力:
  `[diag] altinstr n=.. CB=.. caps=..`  ← CB>0 なら __apply_alternatives(is_kernel_text)が真因
  `[diag] .hyp.text size=..`            ← >0 なら module_finalize pKVM 経路が発火
  `[diag] .plt / .init.plt size=..`     ← module_emit_plt_entry 枯渇の裏取り
  `[diag] .gnu.linkonce.this_module size=..`
切り分け:
  - CB>0 → strip が取りこぼし。strip 修正 or 各 CB の cpufeature 下位15bit を 0x8b 超に
    書換え（0x447868 の cmp で skip させる。.rela/サイズ不変で最小侵襲）。
  - .hyp.text>0 → .hyp.text を名前ごと潰す（find_sec を外す）。
  - 全て clean → load_module 直下の silent -8（0x567298 等）を kprobe で追う。
APK SHA-256: 259AA7AAC3A0C7925C31F6184F52187C7E78DE9900A946C69747D17BA25405C7
確認コマンド: Select-String -Path shark-run.log -Pattern '\[diag\]|direct finit_module'

## 2026-11-28 診断結果：主要3候補すべて clean（APK 259AA7AA）
- `[diag] altinstr n=246 CB=0` → CB残存ゼロ。**apply_alternatives 不発**（strip は正常動作）。
- `.hyp.text size=0` → **pKVM 経路スキップ**（module_finalize 無罪）。
- `.gnu.linkonce.this_module size=0x680` → struct module サイズ 6.18.21 と一致（検査通過）。
- `.plt/.init.plt=0x1` は file 上の placeholder（module_frob_arch が実行時に再計算）。
→ 真因は load_module のエラーフロー内だが、x26 等の **speculative err codegen** で
  静的特定は不可能と判明（0x566a34 は return でなく継続分岐を持つ）。
- module_sig_check(0x56aebc) は -ENOKEY系で -8 でない（strip_module_sig 済）＝無罪。

## 2026-11-28 実証診断ビルド（kretprobe, APK 9C40AE78）
`diag_trace_loader`（plant_core.inc, DIRECT ブロック）を追加。候補ローダ callee に
kretprobe `r:lgN 0x<addr> rv=$retval` を仕掛け、実 finit の各戻り値をログ:
  lg0=module_frob_arch_sections(0x451e78) lg1=apply_relocate_add(0x450a9c)
  lg2=module_finalize(0x45129c) lg3=__apply_alternatives(0x4477c8)
  lg4=early_chk(0x56cf08) lg5=module_sig_check(0x56aebc)
runtime addr = 0xffffffc080000000 + off + slide。K61821X finit(旧3812)を本関数に差替え。
**rv=0xfffffff8(-8) を返す最深の lgN が真因**。hooks_defend kprobe は disarm 済で自前 kprobe 可。
APK SHA-256: 9C40AE780C6FC0DA39CFBE282ECFBE54BC509E746AEAB378B30ABF346E52F393
確認コマンド: Select-String -Path shark-run.log -Pattern '\[lg\]|direct finit_module'

---

## 2026-11-27 hooks_defend 迂回の実装設計（kernel write で .data マジック書き込み）

### 追加で確認した事実（llvm-objdump）
- **フック登録は単一 kprobe**（`register_kprobe` 1回のみ, init_module 内 .init.text+0xa34）
  - kp.symbol_name は `.rodata+0xd3a` で**難読化**（実行時に .text+0x37f0/0x3988/0x121c で復号）
    → フック対象関数名は暗号化。ただし迂回には不要
  - この1個の kprobe ハンドラ(dispatcher .text+0x3144)が phlm/phks/phmd 等を多重化
    → load_module op だけをマジックで無効化でき、他の防御は温存（低検出）
- **ゲート変数は全て書き込み可能 .data・初期値0**（.data file off 0x130 で確認）:
  | 変数 | 役割 | 既定 | writer |
  |---|---|---|---|
  | `.data[0x0]` (u32) | func_13b8 magic1 | 0 | **モジュール内に無し**（外部書き込み専用）|
  | `.data[0x16c]` (u32) | func_13b8 magic2 | 0 | **無し**（外部専用）|
  | `.data[0x8]` (ptr P) | func_1be0 token ptr | init で 24B kvmalloc | init_module |
  | `.data[0x10/0x20/0x30]` | func_1be0 期待値 | 0 | （P と同期・自己整合）|
- func_1be0 は P[0]/P[8]/P[0x10] と .data[0x10/0x20/0x30] の一致判定。init で同期されるため
  **通常は通過**。万一ミスマッチでも、P を読んで .data[0x10/0x20/0x30] に転記すれば成立

### 迂回方針（確定）
load_module ブロックの解除 = フックが func_13b8/func_1be0 両方 0 を返すこと。
**親の kernel R/W 原語で hooks_defend の .data に直接書く**（RSA認証 sysfs を完全迂回）:
1. `.data[0x0]   = 0xDEADBEEF`（u32, 32bit幅で。隣接4Bを壊さない read-modify-write 推奨）
2. `.data[0x16c] = 0xDEADBEEF`（u32）
3. （func_1be0 保険）`P = *(u64*).data[0x8]`; if P: `.data[0x10]=*(u64*)P`,
   `.data[0x20]=*(u64*)(P+8)`, `.data[0x30]=*(u64*)(P+0x10)` ← 既に一致なら無害
4. finit_module → EPERM が消えるはず

### 実装アーキテクチャ

**(A) hooks_defend の .data runtime base を得る**（唯一の新規能力）
- モジュールは module 領域に動的配置。静的 slide とは無関係 → runtime で解決必須
- 候補1（quick probe・子 uid0）: `/proc/modules` を読み "hooks_defend ... 0xBASE" を取得
  - ただし phmdop フックが base を 0 に潰す可能性 → まず診断ログで確認
- 候補2（robust・親の arbitrary read）: `modules` リスト walk
  - `modules`（kernel 静的シンボル）runtime VA = MODULES_STATIC + g_slide
  - head から list を辿り、`struct module.name` == "hooks_defend" を探す
  - `module + offsetof(mem) + MOD_DATA*sizeof(module_memory) + offsetof(base)` = .data base
  - **struct module オフセット（6.18.21-android17）**は実行時に `/sys/kernel/btf/vmlinux`
    をパースして取得（list / name / mem[]）するのが確実。ハードコードは要実測

**(B) マジックを書く**（既存 stage_write を流用）
- stage_write は絶対 runtime VA を取る（例: `stage selinux target=0xffffffe149399669`）
  → base+off をそのまま渡す（slide 加算不要、(A) で既に runtime VA）
- .data は書き込み可能ページ → RO text パッチのような physmap 迂回は不要

### 実装順序・配置の論点（重要）
- 既存シーケンスは「親が全 stage_write → 子を wake → 子が finit_module」
- (A)候補2（親 walk）なら親フェーズに stage 追加するだけで自然（sig_enforce と同様）
  - 前提: **親の read 原語でポインタチェイン（連続読み）が可能か**を要確認
    （現状 selinux_state ポインタは読めている＝単発読みは可能。多段読みの可否が鍵）
- 親 read が多段に使えない場合: (A)候補1で子が /proc/modules から base 取得 → 子→親の
  write 再入経路が必要（plant1 を再実行 or 共有メモリ）。候補2より複雑

### 変更予定ファイル（実装時）
1. `exploit/src/K61821X_plant.c`
   - profile に `modules` 静的 VA フィールド追加（+マクロ）
   - struct module オフセット定数 or 「BTF から取得」フラグ
2. `exploit/src/plant_core.inc`（DIRECT_FINIT_MODULE / 親 stage 列）
   - hooks_defend .data base 解決ルーチン（/proc/modules 診断 → modules walk）
   - stage_write で magic1/magic2 + func_1be0 同期、各段にログ
   - 現 insko_dfd_on sysfs write（EPERM）は診断として残置 or 削除
3. データ収集タスク: `modules` 静的 VA（boot.img シンボル表）と struct module オフセット
   （/sys/kernel/btf/vmlinux or 6.18 GKI ソース）

### 検証ログ（実装後に見る）
- `[hd] base=0x...`（.data runtime base 取得）
- `[hd] magic pre=0x0/0x0 → post=0xdeadbeef/0xdeadbeef`
- `[hd] 1be0 P=0x... sync done`
- `[load] direct finit_module=0 errno=0` ← 成功
- dmesg に `phlm num--=...child-load` が**出ない**（＝ブロック経路に入らない）

### リスク / 未確定
- struct module オフセットの正確性（6.18 → BTF 実測必須）
- /proc/modules が phmdop で 0 化される可能性
- 親 read のポインタチェイン可否（配置を左右）
- func_1be0 の既定通過（保険書き込みで吸収）
- 代替案（却下）: dispatcher .text+0x3144 を `mov w0,wzr; ret` にパッチ
  → モジュール text は RO、physmap エイリアス書き込みが必要で既存原語で困難


## 2026-11-28 kernel逆アセンブルで silent -ENOEXEC を追跡（要点再掲）
確認済み（capstone でローカル逆アセンブル。kernel.img を scratchpad に展開済み）:
- load_module 実行時VA=0xffffffd8bff669e4, slide=0x183fa00000, text link base=0xffffffc080000000。
  file_off = VA - 0xffffffc080000000。printk=0xffffffc0800c896c。
- kallsyms: offsets@file 0x1826948(u32昇順,143640件), relbase=0xffffffc080000000@0x18b2da8。
- **vivo 独自検査を発見**: __apply_alternatives(0xffffffc0804477c8) はモジュールの CB
  (ARM64_CB, cpufeature bit15) alternative に対し `is_kernel_text`(0x3c76c4) でコールバックが
  kernel text 内か検査し、モジュール内アドレス=範囲外なら **silent -ENOEXEC**(0x447a10)。
  分岐 `and w9,cpufeature,#0x7fff; cmp w9,#0x8b; b.hi skip`(0x447868)＝cap下位15bit>0x8b なら
  検査到達前に skip。AGENTS.md の apply_alternatives 仮説が的中。
- 診断ビルドの実測（APK 259AA7AA）で**主要3候補を全排除**:
  `[diag] altinstr n=246 CB=0`（CB残存ゼロ=apply_alternatives 無罪、strip 正常）、
  `.hyp.text size=0`（module_finalize pKVM 経路スキップ=無罪）、
  `.gnu.linkonce.this_module=0x680`（struct module サイズ 6.18.21 一致=通過）。
- 真因は load_module のエラーフロー内だが x26 等 speculative err codegen で静的特定不可
  （0x566a34 は return でなく継続分岐）。module_sig_check は -ENOKEY系で無罪。
- → kretprobe 実証診断へ。v1(生アドレス)は EINVAL 全滅、v2(シンボル名+専用instance,
  entry+return 両方)に修正。最新診断 APK = D78F981D5D80A97F8811020862C771FF45E001C9CA97C3AEE3B7F44BD43ECF0D。
  確認: Select-String -Path log.txt -Pattern '\[lg\]|direct finit_module'
  読み筋: entry が出た最後の関数=到達点、rv=0xfffffff8 を返す最深の関数=真因。
- 参考: 添付 vivo V2562(6.12.58) パッチ＝別機種で稼働中。同系統手法で成功しており
  アプローチは妥当。6.18.21 固有の silent -ENOEXEC が残課題。

## 2026-11-28 診断 v2 結果 → v2.1（APK 91D505DA）
v2 結果: シンボル名 probe は登録成功（module_sig_check/module_frob_arch_sections/
apply_relocate_add/module_finalize/__apply_alternatives, add=OK）。elf_validity_cache_copy/
setup_load_info/simplify_symbols/apply_relocations は EINVAL=inline 済で kallsyms 非存在。
**だが instance lg の trace が空＝発火がルーティングされず（捕捉バグ）**。
v2.1 修正: global バッファに戻し、current_tracer=nop + events/enable=0 でノイズ排除、
`capable` をカナリア（finit 中必ず発火）、`load_module` も追加して到達点確定。
読み筋: capable が出れば捕捉OK。load_module 発火=到達、module_sig_check 等が出た最後＝
到達段階、rv=0xfffffff8 を返す最深=真因。capable だけ出て loader 系が全く出なければ
load_module 到達前（finit 前段 or inline された早期 elf_validity）で -8。
APK SHA-256: 91D505DA8BB80F5B402BBF12AD04A0A383AE9FFF8D89C5898B7724FB0A29B161
確認: Select-String -Path log.txt -Pattern '\[lg\]|direct finit_module'

## 2026-11-28 診断 v2.1 失敗分析 → v3（APK E4E5A39F）
- v2/v2.1 の「trace 空」は誤り。実際は user の grep `\[lg\]` がトレース本体行（`<-` を含む）を
  除外していただけ。かつ global バッファは**デバイス常時の mm_page_free で溢れ**（buffer
  491600件/28M 書込、kswapd0）、`events/enable=0` も効かず先頭 128KB は全部ノイズだった。
- v3 修正（diag_trace_loader）:
  - **隔離 instance** `/sys/kernel/tracing/instances/lgd`（有効化したイベントだけ記録＝mm ノイズ無）。
  - trace を**プロセス内でフィルタ**し、kprobe 発火行（`<-` か `rv=0x` を含む行）だけを
    `[lgT]` 付きでログ。単純 grep `\[lg\]` で発火＋戻り値が全部見える。
  - probe: load_module/module_sig_check/module_frob_arch_sections/apply_relocate_add/
    module_finalize/__apply_alternatives/capable(canary)。entry(p)+return(r rv=$retval)。
- v2 で判明: elf_validity_cache_copy/setup_load_info/simplify_symbols/apply_relocations は
  EINVAL=**inline 済**（load_module に埋め込み）。→ 早期 elf_validity 系が真因なら callee
  probe は出ず、module_sig_check が出た最後になる。
APK SHA-256: E4E5A39FA8C1826F5393B08368E7751085249816AECF21C5EAF211C56F094F6B
確認: Select-String -Path log.txt -Pattern '\[lg'

## 2026-11-28 診断 v3 結果 → v4（APK 654D1012）
- v3 で**捕捉は成功**（隔離 instance＋プロセス内フィルタで `[lgT]...lr6:(... <- capable) rv=1`
  がノイズ無しで取得）。
- だが **diag の finit が errno=1(EPERM)で load_module 未到達**（capable=1 なのに EPERM
  ＝fake-cred/SELinux の window を外した）。原因: diag が arming（新規 instance の大きめ
  バッファ確保含む）を finit 直前にまとめて実行し、cred/spray の window を乱した。
  entry probe は filter（`<-`/`rv=`）で除外されるので lr のみ表示＝設計通り。
- v4 修正（diag_arm/diag_read に分割）:
  - **arm を早期化**（diag_ko_elf 直後、hd-disarm 前）。バッファ 16kb に縮小。
  - finit は**元の syscall に復帰**（実績ある cred window）。直前に trace を1write でクリア。
  - finit 後に diag_read で読取＋フィルタ＋cleanup。
  - これで finit 直前のオーバーヘッド＝trace クリア1回のみ。errno=8 を再現できるはず。
  - 注: hd-disarm の rd_u64(finit(-1)) で capable 等が先に発火するが、直前クリアで除去。
- 真因候補（inline 判明分込み）: 早期 elf_validity/setup_load_info（inline, 直接 probe 不可）
  → これらが真因なら lg1(module_sig_check)が出た最後、loader callee は出ない。
APK SHA-256: 654D1012CF6CF8CC78C018842942FCA1E626128F8B2C8A8EBE31137E2B1BBBE0
確認: Select-String -Path log.txt -Pattern '\[lg'

## 2026-11-28 【重大転換】load_module に到達していなかった（APK 2422B46F）
- v4 診断で finit=errno=8 を再現。だが発火したのは **__arm64_sys_finit_module+0x44 からの
  capable（17回, rv=1）だけ**。module_sig_check（load_module の最初の呼び出し, 6.x:
  sig_check→elf_validity 順）の return probe が**一度も発火せず**＝**load_module 未到達**。
- → これまでの load_module 内解析（apply_alternatives CB検査, PLT, 等）は**到達前なら無関係**。
  真の −8 は **finit syscall glue（load_module 呼び出し前）**にある。
- 逆アセンブルで判明（確認済み）:
  - load_module(0x5669e4) の呼び出し元は 2つ: 0x5659e0（finit 経路 fn1=init_module_from_file
    相当, 0x565768）と 0x565ca8（init 経路 fn2）。
  - fn1 内で load_module 到達前に **0x565800 `bl 0x92a0a4`（引数 w0=2=READING/LOADING_MODULE）
    が非0を返すと、load_module を呼ばずにその値を返す**ゲートがある。
  - 0x92a0a4 は **CFI検査付き LSM フック・ディスパッチャ**（`cmp w16,w17; brk #0x8229; blr`
    の連鎖＝security_hook_list を順に間接呼び出し、最初の非0を返す）。
  - 推測: **vivo ベンダー LSM フックが module 読み込みを silent に −ENOEXEC で拒否**。
    LSM は printk しないので silent、−8、load_module 到達前＝観測と完全一致。
- v5 診断: probe を finit glue チェーンに差替え（init_module_from_file/idempotent_init_module/
  kernel_read_file/security_kernel_read_file/security_kernel_load_data/module_sig_check(sentinel)/
  capable）。**rv=0xfffffff8 を返す最深の関数＝真因**。security_kernel_read_file が −8 なら
  vendor LSM 確定。
APK SHA-256: 2422B46F5D8B123224DCDD0809A17F37352C050A41803FF8A15641BDC156A32E
確認: Select-String -Path log.txt -Pattern '\[lg'

## 2026-11-28 診断 v5 失敗分析 → v6（APK C4D9C9BF）
- v5 は errno=1(EPERM) run で、しかもフィルタ（`<-`/`rv=`）が **entry probe 行を除外**して
  いて kernel_read_file 等の到達可否が判別不能。加えて **capable のシステム全体発火が 16kb
  バッファを溢れさせ loader 発火を evict** した恐れ。errno も run毎に 1/8 で揺れる
  （AGENTS: cold boot 半数失敗と一致）。errno=1=権限(SELinux/LSM)段、errno=8=到達後の
  module 拒否、と推測。
- v6 修正: **capable 除去**（ノイズ源）、フィルタを **instance 内全発火行表示**（entry+return）、
  **バッファ 64kb**、probe は低トラフィックな glue+番兵のみ:
  kernel_read_file / security_kernel_read_file / security_kernel_load_data /
  module_sig_check(番兵) / module_frob_arch_sections(番兵2) / __arm64_sys_finit_module(return=最終errno)。
- 読み筋（**errno=8 の run が必要**。EPERM run は権限段で別物なので数回試行）:
  * module_sig_check/frob が出れば load_module 到達（これまでの解析が復活）。
  * kernel_read_file は出るが security_kernel_read_file 後に止まれば LSM が -8。
  * どれも出ず __arm64_sys_finit_module だけなら、syscall 本体 or init_module_from_file
    (inline) 内の early check が -8。
APK SHA-256: C4D9C9BFE6D021D19F565F5926189DD396E956D33C62AFD05C7C96287EAF5560
確認: Select-String -Path log.txt -Pattern '\[lg'

## 2026-11-28 診断 v6（errno=8 run 取得）→ v7（APK ACB817EA）
- v6 errno=8 run: 発火は **__arm64_sys_finit_module のみ**（lg5/lr5, rv=-9）。
  kernel_read_file/security_*/module_sig_check/frob は全て未発火。
  **rv=-9 は exploit の rd_u64 が使う finit(-1)=EBADF ノイズ**（child-load から多数）。
  実 finit(mfd)→-8 の発火はノイズに evict された。だが確実な事実:
  **実 finit は kernel_read_file にすら到達せず -8＝モジュール読込前に弾かれている**。
- 静的解析（確認済み）: init_module_from_file(fn1 0x565768) 内 0x565800 の `bl 0x92a0a4`
  が load_module 前のゲート。**0x92a0a4 は security_hook_heads(0xffffffc082994000) の
  LSM フックを順に blr（CFI検査 cmp w16,w17; brk #0x8229 付き）し、最初の非0を返す
  ディスパッチャ**（hook off 0x18/0x30/0x48...）。引数は (int, bool)。
  → **vivo ベンダー LSM フックが module ロードを silent に -ENOEXEC 拒否**が最有力。
  ※ security_kernel_read_file/load_data を probe したが未発火＝0x92a0a4 はそれらと別
    （or inline）。
- 曖昧性: module_sig_check 等は inline の可能性があり「未発火≠未到達」。確証には
  ノイズ排除が必要。
- v7 修正: **probe は早期に追加するが有効化は実 finit の直前（diag_fire）のみ**。
  hd-disarm の finit(-1) は probe 無効中なので記録されず、trace は実 finit 1回だけになる。
  → __arm64_sys_finit_module が rv=-8 で出れば確定、その配下で最後に出た関数が到達点。
APK SHA-256: ACB817EAF78DC23A7FF17CA1BBBA85408C07A3B758789B19C31E704DC6158A6E
確認: Select-String -Path log.txt -Pattern '\[lg|direct finit_module'

## 2026-11-28 【決定打】v7 クリーン捕捉 → load_module 到達・早期検証で -8（v8=947747）
- v7（probe 有効化を実 finit 直前のみ）で**ノイズ無しの単一 finit トレース取得**:
  lg5 finit進入 → lg0/lr0 kernel_read_file **rv=375646（読込成功）** →
  lg1/lr1 security_kernel_read_file **rv=0（LSM 許可＝LSM 犯人説は否定）** →
  lg3/lr3 **module_sig_check rv=0（load_module+0x48 から＝load_module 到達確定）** →
  lr5 finit **rv=-8**。**module_frob_arch_sections(lg4)は未発火**。
- 結論: **load_module は到達し module_sig_check 通過、module_frob_arch_sections の前で -8**。
  その区間 = **inline された elf_validity_cache_copy / setup_load_info（最初期 ELF 検証）**。
  → 最初期仮説（早期 silent ELF-validity）が正しかった。LSM/apply_alternatives/PLT は全て無関係。
- 区間（load_module 0x566a2c〜frob 0x567314）の非 inline 呼び出し（確認済み）:
  0x1d290c,0x565710,0x5aa1e4,0x289b40(strcmp),0x569c38(get_modinfo),0x2713b8,0x265480,
  0x2e854c,0x1840fc,**0x56cf08**,0x56cfbc,0x13722e4,0x569d44,0x137236c。
  静的 silent -8 サイト: **0x567298（`bl 0x56cf08` が 0 を返すと発火）**。
- v8: probe を区間候補に差替え（module_sig_check/blacklisted/module_patient_check_exists/
  add_unformed_module/check_modinfo/check_modstruct_version/layout_and_allocate/
  module_frob_arch_sections）。**最後に発火した関数＝到達点、その次が bail**。
  どれも発火しなければ inline の elf_validity/setup 確定＝KO の ELF 構造を 6.18.21 validator が
  silent 拒否 → KO の該当セクション/構造を 6.18.21 に合わせる修正へ。
APK SHA-256: 947747199AFD603D426CB66D91D6333A33A734DCA09A5575338686A043E883DD
確認: Select-String -Path log.txt -Pattern '\[lg|direct finit_module'

## 2026-11-28 v8 は EPERM run（0発火）→ v9 finit ループ（APK F9FF3041）
- v8 run は errno=1(EPERM, 権限段で load_module 未到達)＝0 発火。errno が run毎に 1/8 で
  揺れるため、errno=8 の回を引く必要があった。
- v8 で判明した登録可否: out-of-line=module_sig_check/module_patient_check_exists/
  check_modstruct_version/module_frob_arch_sections。inline=blacklisted/add_unformed_module/
  check_modinfo/layout_and_allocate。
- v9 修正: **diag 内で finit を errno=8 が出るまで最大16回ループ**（各試行前に trace クリア、
  errno==8 で break）。手動再試行不要。region probe は finit_module/capable を含まないので
  finit(-1) ノイズ耐性あり＝errno=8 を捉えればクリーン。
- 読み筋: errno=8 の回で、module_sig_check(必ず)に続き、module_patient_check_exists /
  check_modstruct_version が出るか否かで bail 位置を絞る。どれも出ず frob 前で止まれば
  inline の elf_validity_cache_copy/setup_load_info 確定。
APK SHA-256: F9FF3041D70D51F231EFED9F959CAFCE9FB7CB4FA0A696285EBE45A020025B22
確認: Select-String -Path log.txt -Pattern '\[lg|direct finit_module'

## 2026-11-28 v9 ループ不発 → v10（単発復帰, APK=v8 と同一 947747）
- v9 の finit ループは errno=8 を再現できず（最初の finit が EPERM だと以降も EPERM のまま。
  errno=8 は cred/SELinux の一瞬の window 依存で連続試行では戻らない）。単発 finit に復帰。
  → v10 は v8 と同一ハッシュ 947747。errno=8 の回を引くだけでよい。
- **check_version(0x56ccd0) 完全解析（確認済み）**:
  * x3(kernel crc)==0 → return 1。
  * CRC 一致 → return 1。
  * CRC 不一致 → `pr_warn("disagrees about version of symbol")` + return 0（**print する**）。
  * module_layout が __versions に無い → `pr_warn("no symbol version")` + return 1（print する）。
  * **versindex==0 かつ extindex==0（version セクション皆無）→ fallback stub 0x56539c(mov w0,#-8)
    → return 0（完全 silent！）**。
  → 今回の silent -8 と一致するのは最後の経路のみ＝**KO に version セクションが1つも
    "見つからない"**とき。find_sec は SHT_NULL をスキップするので、null 化や名前破壊で
    __versions/__version_ext が拾われないと発火。
- 疑い: exploit の null_elf_sections が __version_ext_crcs/names を SHT_NULL 化。__versions も
  拾われなければ silent -8。**確定には errno=8 の回で check_modstruct_version(probe済) の発火+rv
  が必要**。
- 想定 fix: version セクションを「find_sec が拾える空の __versions」にして "not found→return 1"
  経路に乗せる（SHT_NULL でなく PROGBITS で残す）、or module_layout CRC をカーネル値に合わせる。
APK SHA-256: 947747199AFD603D426CB66D91D6333A33A734DCA09A5575338686A043E883DD（v8 と同一）
確認（errno=8 の回）: Select-String -Path log.txt -Pattern '\[lg|direct finit_module'

## 2026-11-28 【真因確定】check_modstruct_version(module_layout) が -8（errno=8 run で確証）
errno=8 のクリーントレース（確認済み）:
  lg0/lr0 module_sig_check rv=0（load_module+0x48）→
  **lg5/lr5 check_modstruct_version rv=0（load_module+0x820）← -8 の発生源**。
  module_patient_check_exists 等は未発火（ここで即 return）。
→ **真因 = check_modstruct_version（module_layout の modversions/CRC 検査）が 0 を返す**。
  flags=3 の IGNORE_MODVERSIONS では skip されず無条件で呼ばれる（呼び出し元に flags ゲート無し）。
  check_version の silent-0 経路（versindex==0 かつ extindex==0）に落ちている
  ＝KO の version セクション（__versions / __version_ext）が1つも find_sec に拾われていない。
  exploit の null_elf_sections が __version_ext_crcs/names を SHT_NULL 化したのが一因。
- apply_alternatives CB / PLT / LSM / hyp は全て無関係だった（到達後 or 許可されていた）。
- 修正方針（検討中）: check_version を return 1 に乗せる。
  (a) KO に find_sec が拾える __versions を用意し module_layout を "not found"→return 1、or
  (b) version テーブルの module_layout CRC をカーネル値に一致させる、or
  (c) module_layout の名前を改変して strcmp 不一致→"not found"→return 1。
  いずれも「version セクションが少なくとも1つ find_sec に拾われる」ことが前提（silent-0 回避）。

## 2026-11-28 【回避策実装】fix_modversions（APK E27C0E3C）
真因確定（check_modstruct_version が module_layout の version 不在で silent -8）を受け、回避策:
- t66127_binder.inc:
  1. null_elf_sections の drop[] から **__version_ext_crcs/__version_ext_names を除外**
     （潰すと version セクション皆無→silent-stub 経路に落ちる。findable に保つ）。
  2. 新関数 `fix_modversions`: __version_ext_names/__versions/.rodata* 内の文字列
     **"module_layout" の先頭を 'x' に書換え**（"xodule_layout"）。check_version の strcmp が
     一致せず "symbol not found" 経路 → **return 1**（モジュールロード継続）。他symbolのCRCは
     simplify_symbols 側で IGNORE_MODVERSIONS により無視されるので影響なし。
- plant_core.inc: 両 DIRECT パイプラインに `!fix_modversions(buf,len)` を null_elf_sections 直後に挿入。
- 期待: `[load] null_sections: nulled=N`（以前より減）, `[load] fix_modversions: renamed=M`（M>=1）,
  `check_modstruct_version` が通過して module_frob_arch_sections 以降へ進む。
  成功なら `direct finit_module=0 errno=0`, `[load] mod=1`。
- カーネル側事実: module_layout は __ksymtab idx=5746、__kcrctab(0xffffffc081af51a4..0x81afe110)
  の該当 CRC。find_symbol は CRC ポインタを記述子に書く（非NULL）ので cbz x3 では抜けられない
  →名前不一致で "not found" に乗せるのが最善。
APK SHA-256: E27C0E3C6C6CD6A0FD49063A67E453EF9D5B57E4455AC82F9E977FECDAEE70D4
確認: Select-String -Path log.txt -Pattern 'fix_modversions|null_sections|direct finit_module|\[load\] mod=|\[lg'

## 2026-11-28 renamed=0 → version 合成修正 v12（APK C06C99D4）
- v11 の fix(リネーム) は renamed=0 だった＝KO の version セクションは全て空(sz=0)で
  "module_layout" 文字列も無い＝**KO に modversions 情報が皆無**。find_sec は空セクション
  (sz=0)を拾わず index=0 → silent stub → return 0。
- 逆アセンブルで確定: check_version は **[info+0x80]=__version_ext_crcs(u32 CRC配列),
  [info+0x84]=__version_ext_names(名前blob)** を使う（この kernel の "old path" が ext 形式）。
  両方 index!=0 なら iterate、module_layout を CRC 一致で見つければ return 1。
- **カーネルの module_layout CRC = 0x60801db3**（__kcrctab@0xffffffc081afab6c, idx=5746）。
- v12 修正（fix_modversions を (&buf,&len) 化, realloc で追記）:
  KO 末尾に `[u32 0x60801db3]["module_layout\0"]` を追記し、
  __version_ext_crcs→crc(4B), __version_ext_names→名前(14B) を findable(type=1,flags=2) に設定。
  → check_version が module_layout を発見・**CRC 一致 → return 1**（警告 print 無し）。
  ※CRC はビルド固有。dpd2605 プロファイル専用（DPD2605_MODULE_LAYOUT_CRC）。
- 期待: `[load] fix_modversions: synthesized module_layout crc=0x60801db3 ...`,
  check_modstruct_version 通過 → module_frob_arch_sections 以降へ。
  成功なら `direct finit_module=0 errno=0`, `[load] mod=1`。
APK SHA-256: C06C99D4F78C4B8D9DB829E38E697156A48468F8AC81A009A84A19B8C76207B7
確認: Select-String -Path log.txt -Pattern 'fix_modversions|direct finit_module|\[load\] mod=|\[lg'

## 2026-11-28 v12 ext経路不発 → v13 旧__versions経路（APK 658D7DCF）
- v12（__version_ext_crcs/names に crc 合成）は fix 実行されたが check_modstruct_version rv=0 のまま。
  check_version の [0x80]/[0x84]（ext crcs/names）経路は crc/names の対応が曖昧で不発。
- 逆アセンブル確定: check_version は [info+0x80]!=0 なら ext 経路、==0 なら **[info+0x74]=
  find_sec("__versions")（旧形式 {u64 crc; char name[56]}, 0x40B/entry, name@+8, crc@+0）**。
- v13 修正:
  1. null_elf_sections で __version_ext_crcs/names を再び null（[0x80]==0 を確保 → [0x74] 経路へ）。
  2. fix_modversions を **旧 __versions 形式**に変更: KO 末尾に 0x40B エントリ
     `{u64 0x60801db3; "module_layout"@+8}` を追記し、__versions を findable(type=1,flags=2,
     size=0x40,entsize=0x40) に設定。check_version が module_layout を発見・u64 crc 一致 → return 1。
- 期待: `[load] fix_modversions: synthesized __versions module_layout crc=0x60801db3 ...`,
  成功なら `direct finit_module=0 errno=0`, `[load] mod=1`。errno=8 の回なら check_modstruct_version
  が rv!=0 になり module_frob_arch_sections が発火するはず。
APK SHA-256: 658D7DCF80F6136D366775A54CA6813543670F1A4DD2BAB52AC5A6A7394D4FB5
確認: Select-String -Path log.txt -Pattern 'fix_modversions|direct finit_module|\[load\] mod=|\[lg'

## 2026-11-28 v13 不発 → v14 fix_modversions を最後尾へ（APK 664A5C64）
- v13 も check_modstruct_version rv=0。fix は実行(idx=47,len=0x5ba60)されたが効かず。
  最有力原因: **後続の replace_vermagic/strip_module_sig が末尾追記データを破壊 or offset をずらす**。
- v14 修正: パイプライン順を `...null → replace_vermagic → strip_module_sig → fix_modversions →
  write_whole` に変更（fix_modversions を最後に）。末尾追記が後続で壊されない。
- これで __versions エントリ（crc=0x60801db3, module_layout）が最終ファイルに残り、
  check_version が CRC 一致 → return 1 するはず。
- もし v14 でも rv=0 なら、残る疑いは (a) カーネル CRC 値 0x60801db3 が誤り、
  (b) [0x74] 経路が取られていない（[0x80]!=0）、(c) __versions が find_sec に拾われない
  （sh_size/flags 条件）。その場合は fix_modversions で __versions 現状(type/flags/size)も log する。
APK SHA-256: 664A5C64F87A4360999A100AF3AA7D9EFF65EFDCFF31EAB7303CB016F70D6B61
確認: Select-String -Path log.txt -Pattern 'fix_modversions|direct finit_module|\[load\] mod=|\[lg'

## 2026-11-28 v14 不発（順序変更も効かず）→ v15 診断追加（APK 1024B6F0）
- v14（fix_modversions 最後尾）も check_modstruct_version rv=0。追記データ破壊が原因ではなかった。
  理論上は通るはず（__versions findable 化, crc=0x60801db3 合成, 旧形式エントリ）なので、
  残る疑いは (a) カーネル CRC 値が誤り, (b) __versions の元状態/find_sec 条件。
- v15 で診断2つ追加:
  1. fix_modversions: `__versions[47] BEFORE type=.. flags=.. size=.. off=..`（元状態）
  2. finit 直前: `kern module_layout crc=%#llx (want 0x60801db3)`
     ＝実行時に __kcrctab(0xffffffc081afab6c+slide) を rd_u64 で読み、合成値と比較。
- 判定: crc が 0x60801db3 と違えば (a) CRC 値ミス（KASLR/アドレス誤り）。合えば (b) セクション
  認識の問題（find_sec が拾わない or [0x74]経路でない）。
APK SHA-256: 1024B6F0DB5B48F329423ED2A7E883820797BA27D2BCB0E97E153A77EDAEEBB0
確認: Select-String -Path log.txt -Pattern 'fix_modversions|kern module_layout|direct finit_module|\[load\] mod=|\[lg'

## 2026-11-28 v15 診断確定 → v16 index fetchargs（APK BBAA4A31）
- v15 診断結果（重要）: `__versions[47] BEFORE type=1 flags=0x2 size=0 off=0x23bc0`
  ＝**__versions は元から findable**（type=1,ALLOC）だった。かつ `kern module_layout crc=0x60801db3`
  ＝**合成 CRC は正しい**。なのに check_modstruct_version rv=0。
  → CRC もセクション認識も正しいはずなのに失敗＝check_version が実際にどの index 経路かが鍵。
- v16: check_modstruct_version(x0=info) の entry probe に fetchargs を追加し、
  **version-section index を読む**: v74=+0x74(x0), v80=+0x80(x0), v84=+0x84(x0)。
  判定:
  * v74=47 → [0x74] 旧経路（私の entry 使用）→ それでも -8 なら data/layout 問題。
  * v74=0 かつ v80=0 → silent stub（find_sec が __versions を拾っていない＝setup の条件）。
  * v80!=0 → ext 経路（__version_ext の null が効いていない）。
APK SHA-256: BBAA4A31B702CF2DB5E0047CEE2031EDF1AD7E358FEABFE40506980316ABD03F
確認: Select-String -Path log.txt -Pattern 'fix_modversions|v74=|check_modst|direct finit_module|\[lg'

## 2026-11-28 v16で index 全0確定 → v17 書込ファイル実状 readback（APK 64645DBD）
- v16 決定的: `check_modstruct_version ... v74=0 v80=0 v84=0`＝全 version index が 0＝silent stub。
  つまり **find_sec が __versions を拾っていない**（file 上は type=1,flags=0x2,size=0x40 のはず）。
- find loop (0x566f58) は sh_flags bit1 (SHF_ALLOC) を要求。私の section は flags=0x2 を持つのに
  見つからない＝(a) 書込ファイルで sh[47] が期待通りでない、(b) カーネルが読込後に ALLOC を
  クリアしている、のいずれか。
- v17: diag_ko_elf（kb=書込済み bound を再読込）に __versions/__version_ext_crcs/names の
  type/flags/size/off を dump 追加。これで書込ファイルの実状を確認。
  * sh[47] が type=1,flags=0x2,size=0x40,off=0x5bb60 なら → ファイルは正しい＝カーネル側で
    ALLOC クリア等。別アプローチ（find_sec を通さず index を立てる等）が必要。
  * 原状(size=0)なら → write_whole/realloc の問題。
APK SHA-256: 64645DBDBEA0FFF1013F8F14B6AE060D1746C9AC134CC19F3A64016E935C1E50
確認: Select-String -Path log.txt -Pattern '\[diag\] __vers|fix_modversions|v74=|direct finit_module'

## 2026-11-28 v17 書込ファイルは正しい → v18 カーネル sechdrs 読取（APK 2D5F263D）
- v17 確定: 書込 bound は正しい（`__versions idx=47 type=1 flags=0x2 size=0x40 off=0x5bb60`,
  __version_ext は null=type0）。なのに v74=0。
  → カーネルが読込後の sechdrs で sh[47] を期待通り見ていない（ALLOC クリア等）か find_sec の別条件。
- v18: check_modstruct_version probe で **カーネルのロード済み sechdrs の sh[47] を直接読む**:
  cf=sh[47].sh_flags, ct=sh[47].sh_type（sechdrs=[info+0x20], sh[47]=+0xbc0, flags=+8, type=+4）。
  判定:
  * cf=0x2 ct=1 → カーネルも正しく見えている＝find_sec の別条件/別 sechdrs（深い謎）。
  * cf=0 → カーネルが ALLOC をクリア（early find+clear の順序問題）。別アプローチ必要
    （ext 経路再挑戦 or カーネル書込 or 別 index 手法）。
APK SHA-256: 2D5F263D70066C1164750F2A641218523B5D3BF8F512A698833F4F33E81E6C90
確認: Select-String -Path log.txt -Pattern 'v74=|cf=|\[diag\] __vers|direct finit_module'

## 2026-11-28 v18 cf/ct は fetcharg バグ → v19 修正（APK A3FEB3F0）
- v18 の cf=0 ct=0 は**誤り**: fetcharg `+8(+0xbc0(+0x20(%x0)))` が3段 deref になっていて
  （sh[47] 先頭をポインタ扱いで再 deref）ゴミ=0 を読んでいた。
- v19: 2段 deref に修正。
  cf=+0xbc8(+0x20(%x0))=sh[47].sh_flags, ct=+0xbc4(+0x20(%x0))=sh[47].sh_type,
  en=+0x3c(+0x10(%x0)):u16 = e_shnum（hdr=[info+0x10]）。
  判定:
  * cf=0x2 ct=1 en>=48 → カーネルも sh[47] を正しく保持＝find_sec が拾わない深い条件。
  * cf=0/ct=0 → カーネルが本当に zero 化（別アプローチ）。
  * en<48 → e_shnum が縮んで section 47 が範囲外（section 追加が必要）。
APK SHA-256: A3FEB3F0286B3EEF575BBDCB2DBEB24D960DE2DAF23BC8A13A1D91B5C6EBD524
確認: Select-String -Path log.txt -Pattern 'v74=|cf=|direct finit_module'

## 2026-11-28 v19: sh[47] 正しいのに v74=0 → v20 名前解決を調査（APK 3C5E59F0）
- v19 確定: `v74=0 cf=2 ct=1 en=59`＝カーネルの sh[47] は type=1/ALLOC/範囲内で正しい。
  なのに find_sec("__versions") が index.vers を立てない。ALLOC/型/名前/範囲 全て OK なのに不一致。
  元 __versions(sz=0)でも v74=0 なので、この KO の __versions は元から find_sec に拾われない。
- 残る疑い: sh[47].sh_name が正しく "__versions" に解決されているか（e_shstrndx/secstrings 問題）。
- v20 診断: runtime で v74/v80/v78(各index), shn=sh[47].sh_name, ssx=e_shstrndx。
  file 側(diag_ko_elf)で e_shstrndx/e_shnum と各 version section の shname。
  突き合わせ: runtime shn と file shname が一致し ssx が正しい shstrtab を指すなら、
  名前解決は正常＝find_sec の別条件（深い）。不一致なら kernel コピーで sh_name/secstrings が壊れている。
APK SHA-256: 3C5E59F03B37924BB32B950F638709601C597254A8659B0B3AB1BE701F610961
確認: Select-String -Path log.txt -Pattern 'v74=|shn=|\[diag\] e_shstrndx|\[diag\] __vers|direct finit_module'

## 2026-11-28 【真のバグ特定】version スキャンのゲート → v21 本命修正（APK BD10BCD2）
- v20 突き合わせ: runtime shn=154=file shname=154, ssx=55=file e_shstrndx=55（名前解決は正常）。
  v78=28（.modinfo は find 成功）。だが v74=0 v80=0。
- **制御フロー逆アセンブルでバグ確定**: setup_load_info の version スキャンは
  `0x566eec cbz w20, 0x567604`（w20=__version_ext_names の index）で分岐。
  **__version_ext_names を null 化すると w20=0 → 0x567604 へ飛び、__versions find ループ
  (0x566f58)を丸ごとバイパス → 全 version index=0 → check_modstruct_version が silent
  -ENOEXEC fallback**。
  ＝exploit の null_elf_sections が __version_ext を潰したことが根本原因だった。
- v21 修正（最小・確実）:
  1. null_elf_sections の drop[] から __version_ext_crcs/names を除外（潰さない）。
  2. fix_modversions を書換え: __version_ext_names/__version_ext_crcs/__versions を
     **findable(type=1,SHF_ALLOC)＋空(size=0)** に矯正（データ合成・realloc 不要）。
  → w20≠0 で __versions スキャンも走り、[0x80]≠0 で check_version は ext 経路、
     size<4 で「not found」→ return 1。check_modstruct_version 通過。
- 期待: `[load] fix_modversions: ... findable empty` ×3, `fixed=3`。
  成功なら check_modstruct_version rv=1 → module_frob_arch_sections 発火 →
  `direct finit_module=0 errno=0`, `[load] mod=1`。
APK SHA-256: BD10BCD207DD259D57CD1F26D9B6915BDAC055524AC2777285BCA2E8552BF7E6
確認: Select-String -Path log.txt -Pattern 'fix_modversions|v74=|check_modst|direct finit_module|\[load\] mod=|\[lg'

## 2026-11-28 19:53 flags=3→2 で version スキャンを走らせ、module_layout crc を合成
- 確認済み（静的逆アセンブル）: load_module にインラインされた setup_load_info 内、
  0xffffffc080566da0 で `w22 = [sp+0x4c]; tbnz w22,#0, skip` のゲートがある。
  [sp+0x4c] は prologue の `mov w22,w2`→`str w22,[sp,#0x4c]` で保存された finit flags。
  → flags bit0 = MODULE_INIT_IGNORE_MODVERSIONS が立つと __versions/__version_ext の
  スキャンを丸ごとスキップし、index.vers/ext=0 → check_modstruct_version が silent
  -ENOEXEC stub(0x5653a0) に落ちる。これが silent errno=8 の真因。
- 確認済み: これまでの fix_modversions(「findable 化」)が全て無視されていたのは、
  flags=3 でスキャン自体が走っていなかったため（v74=0 v80=0 のまま）。
- 変更したファイルと理由:
  - exploit/src/plant_core.inc: direct finit 2箇所(≈3514, ≈3900)の flags 3→2。
    IGNORE_VERMAGIC(bit1)は維持、IGNORE_MODVERSIONS(bit0)を外しスキャンを走らせる。
  - exploit/src/t66127_binder.inc: fix_modversions を書き換え。KO は version 情報が空
    なので、ファイル末尾に module_layout の crc 0x60801db3 を ext 形式
    (__version_ext_crcs=u32[1], __version_ext_names="module_layout\0") と legacy 形式
    (__versions=64B entry) の両方で合成し、各セクションを findable(PROGBITS+ALLOC)に。
    早期 sh_addr=hdr+sh_offset により追記バイトがそのまま読まれる。
- APK: app/app/build/outputs/apk/release/app-release.apk
  SHA-256: 9C65EA1C02C81497558655BD6102C5855C40992F8798B2253FC3491C0595F05E
- 次にやること: 端末で実行しログ確認。期待する分岐:
  1) errno=0 / mod=1 / /sys/module/kernelsu 出現 → 成功
  2) dmesg "module_layout: disagrees about version" → crc 照合は走ったが値違い(要再計算)
  3) まだ silent errno=8 → ext 反復セマンティクスが想定と違う(sh_link 等) 要追加調査
  ※ 以前のような silent -8 でも、v74/v80 が非0になっていればスキャンは走っている。

## 2026-11-28 20:10 flags=2→0: vendor が両 IGNORE ビットを拒否トラップ化
- 確認済み(実機ログ): flags=2 で check_modstruct_version が **rv=1 でパス**(v74=47 v80=48)。
  合成 crc と flags bit0 クリアが効いた。だが errno=8 継続、失敗は後段へ移動。
- 確認済み(静的): load_module+0x840 で `w22=[sp+0x4c]=flags; tbnz w22,#1, epilogue(x26=-8)`。
  bit1=IGNORE_VERMAGIC が立つと直接 -ENOEXEC 復帰。0x566a34 は `mov w0,w26; ret` の復帰点。
  → この vendor カーネルは **IGNORE_MODVERSIONS(bit0) と IGNORE_VERMAGIC(bit1) の両方を
  拒否するよう改造**されている(改ざん対策)。flags は 0 でなければ必ず弾かれる。
- 変更したファイルと理由:
  - exploit/src/plant_core.inc: direct finit 2箇所の flags 2→0。
- flags=0 で成立する根拠:
  - bit0=0 → version スキャン実行(合成 module_layout crc で check_modstruct_version 通過)
  - bit1=0 → +0x840 通過し same_magic(load_module+0x860)へ。has_crcs=true(__versions合成済)
    なので same_magic は空白以降の suffix のみ比較。replace_vermagic が
    "<rel> SMP preempt mod_unload modversions aarch64" を書くので suffix 一致見込み。
  - 各シンボルの check_version は「KO の表に無い→return 1」で simplify_symbols も通過見込み。
- APK SHA-256: 1032FA3C25E379E5DEF16B40C0CDC0A47B384115D9181448D8CF90C7C26B7875
- 次にやること: 実機ログ確認。
  期待: check_modstruct_version rv=1 の後 module_frob_arch_sections 発火→errno=0/mod=1。
  失敗時: dmesg "version magic ... should be ..." なら vermagic suffix 不一致(要調整)。
  别の errno=8 なら +0x878 get_modinfo(key2)分岐 or simplify_symbols 要追加調査。

## 2026-11-28 20:25 flags=0 で reloc/finalize 段まで到達、診断プローブ追加
- 確認済み(実機ログ, flags=0): 以下まで全て通過(rv=0/1):
  module_sig_check rv=0 → check_modstruct_version rv=1(+0x820) →
  module_patient_check_exists rv=0(+0x89c) → module_frob_arch_sections rv=0(+0x934) →
  module_patient_check_exists rv=0(+0xd28)。same_magic(vermagic)突破=flags=0 正解だった。
  失敗(-8)は +0xd28 以降の reloc/symbol/finalize 段に移動。
- 静的: +0xd28..+0x1e00 は find_module_sections の strcmp カスケード。apply_relocations/
  simplify_symbols/module_finalize はさらに後。正確な -8 位置は静的では高コスト。
- 変更: exploit/src/plant_core.inc DIAG_SYM に 8=simplify_symbols, 9=apply_relocations,
  10=module_finalize, 11=complete_formation を追加(純診断、LOAD 挙動は不変)。
- APK SHA-256: 6A8A7DE5DAAA16CC4B8E867B5FD9C1B0C6AB4A97B7B1CB75FB324FAB921459A8
- 次にやること: 実機ログで最後に発火したプローブを確認し -8 の関数を特定。
  有力: apply_relocations の -ENOEXEC(未対応 reloc) か module_finalize(apply_alternatives)。
  inline の関数は add=-1 になるが、どれかは発火するはず。

## 2026-11-28 20:40 -8 は +0xd28..module_finalize 間（reloc 段）、apply_relocate_add 疑い
- 確認済み(実機ログ): module_finalize は登録(add=57)も**発火せず** → -8 は +0xd28 と
  module_finalize の間。simplify_symbols/apply_relocations は inline(add=-1)で直接不可視。
- 静的: load_module+0x22f4 `bl 0x450a9c`(=apply_relocate_add, プロローグ署名で確認)、
  直後 `tbnz w0,#0x1f` で負値→エラー。apply_relocate_add は r_type スイッチを持ち、
  未対応型は +0x7cc `mov w0,#-8`(ENOEXEC)。errno=8=ENOEXEC と一致
  (simplify_symbols の未解決なら -ENOENT=2 のはずなので reloc 段が濃厚)。
- 変更(純診断): 
  - t66127_binder.inc diag_ko_elf に SHT_RELA の r_type ヒストグラム + SHT_REL 検出を追加。
  - plant_core.inc DIAG_SYM に 12=apply_relocate_add を追加。
- APK SHA-256: 8D7FCE9248FFF40918FAB4FA4134A22673E910146CC8FF952C83772A9F6EB12D
- 次にやること: 実機ログで (a)apply_relocate_add が発火し rv<0 か、(b)KO の r_type 一覧。
  未対応 r_type が判れば、その reloc を KO 段階で等価変換 or 事前解決する方針。

## 2026-11-28 21:05 apply_relocate_add -8 の経路を3つに特定、emit 関数で切り分け
- 確認済み(実機ログ): apply_relocate_add が複数セクション rv=0 → 最後の1セクションで rv=-8。
  r_type は全て標準(275/277/283/261/257/278/285/286/284/260)。未対応型ではない。
- 静的解析:
  - count_plts(0x4522ac): CALL26/JUMP26 を st_shndx != dstsec->sh_info でカウント。
    SHN_ABS(0xfff1) も別セクション扱いで**カウントされる** → ABS バインドで PLT 不足説は否定。
  - apply_relocate_add の -8(+0x7cc) 到達は3経路のみ:
    +0x444 module_emit_plt_entry(0x451b44)==0 / +0x79c module_emit_veneer_for_adrp(0x451d20)==0
    / +0x7ec 未対応型(該当せず)。overflow は veneer 経由で処理される設計。
- 変更(純診断):
  - DIAG_SYM に 13=module_emit_plt_entry, 14=module_emit_veneer_for_adrp 追加。
  - diag_ko_elf に「CALL/JUMP26 と ADRP が SHN_ABS を指す数」を出力。
- APK SHA-256: 6B04CD56D0B93CABDC1D03A73B7E128A6C5924B424C202A0FAA6F0C15172DFE8
- 次にやること: 実機ログで (a)どちらの emit が rv=0 か → 失敗 reloc クラス確定、
  (b)abs_target 数。これで PLT/veneer プール枯渇か範囲外かを切り分ける。

## 2026-11-28 21:30 真因確定: ADRP(type 275) レンジ overflow（モジュールが遠い）
- 確認済み(dmesg): "module kernelsu: overflow in relocation type 275 val ffffffc0efbc6c60"
  type 275 = R_AARCH64_ADR_PREL_PG_HI21。val=スライド後カーネルアドレス(bound GATE_SYM)。
- 確認済み(実機): module=0xffffffe14fdfbfc0 (vmalloc領域)、対象=0xffffffc0ef.. (カーネル)。
  差 約139GB。ADRP は ±4GB しか届かず、レンジ overflow 用 veneer 無し(843419専用のみ)→ -8。
  両 emit 関数(plt/veneer)は発火せず = overflow printk 経路(+0x7c8)で -8。
- 診断: ADRP total=1288 中 abs_target(bound)=101。CALL/JUMP26 total=1718 中 abs_target=1388
  (こちらは PLT ベニアで届く)。データ参照の ADRP が届かないのが本質。
- 本質: この KO は外部カーネルシンボル(データ)を GOT ではなく直接 ADRP+ADD/LDR(small code
  model)で参照。モジュールが near-module 領域でなく vmalloc遠方に置かれるため全て overflow。
- 修正方針(案): ADRP(275)+lo12(277/278/284/285/286) のペアを、絶対アドレスの
  リテラルプールロード(LDR literal, ±1MB)に書き換え、該当 reloc を除去。
  bind で絶対値は既知。UNDEF の ADRP ターゲットがあれば kallsyms で先に解決してから変換。
  KO text ~367KB < 1MB なので末尾の単一プールで全 LDR literal が届く見込み。
- 次: 上記 ADRP→リテラルプール変換を実装するか判断。

## 2026-11-28 22:00 ADRP(275) レンジ修正を実装: リテラルプール変換
- 実装: exploit/src/t66127_binder.inc に fix_adrp_range() 追加。plant_core.inc の
  両 finit パイプラインで bind_symbols 直後に挿入。
- 動作: SHT_RELA を走査し、type 275(ADR_PREL_PG_HI21) で symbol が SHN_ABS(bind 済みの
  カーネルアドレス) のものを対象。各対象セクションのデータをバッファ末尾へ複製し、末尾に
  8整列のリテラルプール(Page(S+A)=（値&~0xFFF))を付与。ADRP 命令を
  `LDR Xd,[PC,#pool]`(0x58000000|imm19<<5|Rd) に置換。lo12 reloc(277/278/284/285/286)は
  温存 → kernel が適用し Xd=Page+lo12=元の値。275 entry は .rela 書き直しで除去。
  module-local ADRP は非対象。bind は GATE_SYM に加え live_kallsyms でも ABS 化するので
  外部参照はほぼ全て ABS で捕捉。ペアリング不要(lo12 は ADRP の Rd を base に使うため)。
- 期待: apply_relocate_add が 275 overflow せず全 reloc 適用 → module_finalize 到達 →
  errno=0 / mod=1。診断で fix_adrp_range: converted=N, 275 histogram 減少を確認。
- APK SHA-256: 14DE38BDCFC5EC3E4870528CA6C6F7E1FFAD5FE5B9FE84AF04830E50E6EE098B
- 次: 実機ログ。converted 数、undef_adrp(0 であること)、finit errno を確認。

## 2026-11-28 22:20 ADRP変換後も別の275がoverflow、残275の正体を診断
- 確認済み(実機): fix_adrp_range converted=101 undef_adrp=0、275 が1288→1187。だが
  まだ "overflow type 275 val ffffffc0c5fe6c88"(カーネルアドレス)。
- 矛盾: undef=0 で ABS 全変換済みなのに、カーネルアドレスを指す 275 が残存。残り1187の中に
  「定義済みセクションなのにカーネルアドレスに解決される」シンボルがいる可能性。
- 変更(純診断): diag_ko_elf に残275の分類(abs/undef/def/def_kernelval)と、カーネル値を持つ
  defined シンボルの shndx/val/名前ダンプを追加。
- APK SHA-256: 024BF661A7450280364139E4A1E36E51D253CC2FAEDDA43614326FE7790860AD
- 次: rem275 の内訳と 275 defK の名前で正体を特定し、変換条件を拡張。

## 2026-11-28 22:50 原因=.codetag.alloc_tags、リネームで in-module 化
- 確認済み(実機): 残 275 の overflow は .codetag.alloc_tags(sec9) のシンボル参照。
  null 化してもカーネルは CONFIG_MEM_ALLOC_PROFILING の per-module codetag 領域
  (0xffffffc0.., モジュール 0xffffffd0.. から約64GB)に解決 → ADRP overflow。
  val はブート毎に変化(KASLR)=実在のカーネル割当。
- 修正: null_elf_sections で .codetag.alloc_tags を null 化せず sh_name=0(空名)にリネーム、
  type=PROGBITS/flags=ALLOC|WRITE 維持。カーネルの codetag ローダは名前照合で無視し、
  セクションはモジュール内に配置 → シンボルが in-module に解決 → .text の ADRP が届く。
  .rela.codetag.alloc_tags は null のまま(実行時 profiling 既定 off なので tag 未使用)。
- APK SHA-256: 2E74094AB5491BEC3E7FE6805F822D31AC8A79EE772920BDD28EB11FCF5762C3
- 次: 実機ログ。apply_relocate_add 全 rv=0 → module_finalize 到達 → errno=0/mod=1 期待。

## 2026-11-28 23:30 relocation突破! 残EPERMは module_finalize/alternatives
- 確認済み(実機): fix_adrp_range + codetag rename で apply_relocate_add 全12回 rv=0
  (ADRP overflow 完全消滅)。だが errno=1(EPERM, サイレント=kmsg無)。
  トレース: ...apply_relocate_add rv=0 まで発火、module_finalize(probe10)未発火。
- 静的: load_module+0x2394 で bl 0x45129c = module_finalize(arm64)。内部で .altinstructions→
  apply_alternatives_module(0x447a28)、.init.eh_frame(0x44a420)、.hyp.text(0x20f47c)を処理。
  +0x2398 で負値チェック→エラー。probe10未発火は module_finalize が NOKPROBE のため。
  遠方モジュールで alternative の分岐/ADRP パッチが overflow → module_finalize 負値 → EPERM。
  (AGENTS.md 当初の apply_alternatives_module 焦点と一致)
- 修正: null_elf_sections に .altinstructions/.altinstr_replacement/.rela.altinstructions 追加。
  module_finalize が find_section(.altinstructions)=NULL でスキップ、元命令で動作(安全な既定)。
- 診断: diag_arm を symbol+offset プローブ対応に改修、DIAG_SYM に load_module+0x2314/2388/2398/2460
  を追加(EPERM 位置のブラケット用, kprobe のみ)。
- 注意: errno=1 はフレーク cred(load_module前)と module_finalize の2要因が混在。数回実行要。
- APK SHA-256: 95E905DC725A0366D4717D22EFA701528636AA406E6A30448F2B5D93C6C004BF
- 次: 実機ログ。apply_relocate_add 後、module_finalize を通過し errno=0/mod=1 になるか。

## 2026-11-28 23:55 offset probe 不可、callee を kallsyms 名前解決して probe
- 確認済み(実機): offset プローブ lg15-18 全て add=-1 errno=22
  (load_module が NOKPROBE で offset kprobe 不可)。complete_formation も add=-1。
  module_finalize(add=57 登録)は未発火 → EPERM は reloc ループ直後〜module_finalize 手前で
  確実に発生(2回連続 errno=1、フレークではない)。alternatives strip では未解決。
- 実装: diag_resolve(slide) 追加。post-reloc callee のリンクアドレス
  (0x1350524, 0x134e54c, 0x56b5d4) を addr=link+slide で /proc/kallsyms から名前解決し、
  indices 19-21 に retprobe 登録。diag_fire の有効化範囲を +6 拡張。
- APK SHA-256: 6EE47261B78BC7F43D56688ABB4643682D7FB112967E115DBD7B3EC4E9331DF1
- 次: 実機ログ(load_module 到達回)。resolve 行で名前、lg19-21/lr19-21 の発火と rv を見て
  EPERM を返す関数を特定する。

## 2026-11-29 00:10 EPERM源は module_finalize(0x45129c)、callee を probe
- 確認済み(実機, resolve): post_relocation の末尾 = sort_extable(0x1350524) →
  __memcpy(0x134e54c, percpu copy) → add_kallsyms(0x56b5d4) → return module_finalize(0x45129c)。
  sort_extable/__memcpy/add_kallsyms はエラー返さない。__memcpy は汎用でトレース溢れ。
  → EPERM は module_finalize(0x45129c) の戻り値。probe10 "module_finalize" は別シンボルに
  解決された疑い(未発火)。
- 実装: diag_resolve ターゲットを {module_finalize 0x45129c, apply_alternatives_module
  0x447a28, eh_frame 0x44a420, add_kallsyms 0x56b5d4} に変更。NT=4, indices 19-22。
- APK SHA-256: 38C9AA26F91E9C73C1ABD9D8DD07FE074F261197DC8FD7867202D9F0D8324E82
- 次: 実機ログ。lr19(module_finalize) rv が負値か、どの callee(lr20/21/22)が負値を返すか確認。

## 2026-11-29 00:30 EPERM サイレント源は complete_formation 領域(module_finalize後)
- 確認済み(実機): lg19 module_finalize add=57登録済だが未発火。lg20 apply_alternatives
  add=77登録済未発火。lg22 add_kallsyms add=-1 errno=2(probe不可)。
- 静的: load_module 全体の EPERM(-1) サイレント設定箇所は全て module_finalize(+0x2394)より後:
  +0x2460(0x142a8c ERR_PTR), +0x29a0(bl 0x4e5f14 ERR_PTR→x26), +0x29c4(bl 0x56be20),
  +0x2af4(bl 0x569788)。= complete_formation 領域。
  → module_finalize は実際には通過し lg19 kprobe が発火しないだけの可能性。
- 実装: diag_resolve ターゲットを {module_finalize 0x45129c, 0x4e5f14, 0x56be20, 0x569788}
  に変更。どこまで実行が進むか確認。
- APK SHA-256: 2D970FAB6A9B0F4050C03BEE773AF8540612A8B6F63C24C38AFA6D494E1196EB
- 次: 実機ログ。lr19-22 の発火と rv、名前解決で 0x4e5f14/0x56be20/0x569788 の正体確認。

## 2026-11-29 00:50 module_finalize は無実、EPERM は complete_formation の ERR_PTR
- 確認済み(静的): module_finalize のエラー経路は両方 printk 付きで -8 を返す
  (alt→0x451664 printk+apply_alt値, eh_frame→0x451684 printk+mov w0,#-8)。
  我々の EPERM はサイレント -1 なので module_finalize は原因でない(通過済、lg19は arm失敗で未発火)。
- サイレント -1 候補(全て module_finalize 後, complete_formation):
  +0x2450 bl 0x142a8c(x1=LONG_MAX)→ERR_PTR→mod+0x508, +0x29a0 bl 0x4e5f14(ERR_PTR),
  +0x29c4 bl 0x56be20, +0x2af4 bl 0x569788。
- 実装: diag_resolve ターゲットを {0x142a8c, 0x4e5f14, 0x56be20, 0x569788} に変更。
- 注意: shark-run.log を実行前に削除(古いエントリ混入防止)。
- APK SHA-256: BAE404BC3938EED5C36FC729C45879E523886454CC677451CF2BDB60AB61C9CD
- 次: resolve で4関数の名前、lr19-22 の rv(負値=ERR_PTR が EPERM 源)を確認。

## 2026-11-29 01:20 complete_formation 内で停止、probe 残留修正
- 確認済み(実機, resolve): 0x142a8c=strndup_user, 0x4e5f14=parse_args,
  0x56be20=mod_sysfs_setup(登録), 0x569788=do_init_module(登録)。
  mod_sysfs_setup/do_init_module 未発火 → EPERM は mod_sysfs_setup 手前。
  strndup_user/parse_args は errno=17 EEXIST(前回ランの probe 残留)で測定不能だった。
- namespace メッセージは dmesg に出ない → +0x28f4 namespace 検査(simplify_symbols 由来の
  共有エラーハンドラ)は無関係(relocation 通過済)。
- 修正: diag_resolve で enable=0 無効化→削除→登録 にし残留 probe を解消。
- APK SHA-256: 50BB48F5D9D6879E8B20093D930E4E69864CF6CE4404DD5C6E5FC206AC9BB6A9
- 次: clean な状態で lr19(strndup)/lr20(parse_args)/lr21(mod_sysfs_setup) の発火と rv を確認。
  parse_args が ERR_PTR を返すか、mod_sysfs_setup まで到達して失敗か切り分け。

## 2026-11-29 02:00 ★根本原因確定★ vendor module notifier が NOTIFY_BAD → -EPERM
- 確認済み(静的): load_module+0x2940-0x2958 =
  blocking_notifier_call_chain(&module_notify_list[0xffffffc0827986c8], MODULE_STATE_COMING, mod)。
  +0x295c and w8,w0,#~0x8000 (NOTIFY_STOP除去) → +0x2960 subs w8,1,w8 → +0x2968 cbnz → error。
  notifier が NOTIFY_BAD(2) を返すと notifier_to_errno → -EPERM(-1)。
  = errno=1・printk 無し・relocation/finalize 通過後、に全て一致。
  → vivo がモジュール拒否の module notifier を登録している(典型的 vendor anti-module)。
- 対策: setup フェーズ(parent, child の finit 前)で module_notify_list.head(+0x40)を
  stage_write で NULL 化し、notifier チェーンを無効化。チェーンもログ出力(call アドレス)。
  KERNEL_61821 限定。head NULL は PoC 目的(再起動で復帰)。
- APK SHA-256: BADB1FB8917A404AACCC50C14A0D7F8C4B3B3C9DA03D26E58B769DFF92A768CB
- 次: 実機ログ。[nfy] チェーン内容と、finit errno=0/mod=1 になるか確認。
  成功なら KSU KO ロード達成(PoC 目標)。head NULL で副作用あれば surgical unlink に変更。

## 2026-11-29 02:30 notifier は空、EPERM は do_init_module(mod->init)が濃厚
- 確認済み(実機): [nfy] module_notify_list head=0(チェーン空) → notifier は EPERM 源でない(仮説外れ)。
  head NULL 化は無害(元々0)。
- 静的: mod_sysfs_setup に -1 経路なし(sysfs は -ENOMEM/-EEXIST→errno≠1)。
  do_init_module は +0x0d4 bl 0x56b224(=do_one_initcall, mod->init 呼出)。init が負値を返すと
  do_init_module は printk 無しで cleanup→その値を返す = サイレント errno=1 と一致。
  → カーネルのモジュールローダは全段通過、KernelSU 自身の init が -EPERM を返している可能性大
  = KO ロード自体は成功(AGENTS.md コア目標達成見込み)。
- 実装: diag_resolve ターゲットを {do_one_initcall 0x56b224, 0x56a8a4, mod_sysfs_setup,
  do_init_module} に変更。do_one_initcall が child-load で rv=-1 発火なら確定。
- APK SHA-256: 5D98EB8F9BDA7D553F53B86D627AA7728A77277CD45CF889154EF98F10399FF8
- 次: lr(do_one_initcall) の発火と rv=-1 を確認。確定なら残りは KernelSU init レイヤー。

## 2026-11-29 02:50 ★結論★ カーネルローダ突破、残EPERMは do_init_module(KernelSU init)
- 確認済み(実機, 安定ブート): module_notify_list head=0(空)→notifier は無関係。notify-null 撤去
  (余計な stage_write が UAF plant を不安定化→連続実行でリブートしていた。撤去で安定復帰)。
- 消去法による結論(errno=1=-EPERM=-1):
  * mod_sysfs_setup 失敗なら errno は 12(ENOMEM)/17(EEXIST) のはず。実際は 1 → mod_sysfs_setup
    は成功し do_init_module に到達している。
  * do_init_module → do_one_initcall(mod->init)。init が負値を返すと printk 無しでそれを返す
    = サイレント errno=1 と一致。
  → ★カーネルのモジュールローダは全段通過(sig/modversions/vermagic/relocation/ADRP/codetag/
    finalize/alternatives/notifier/sysfs)。残る -EPERM は KernelSU 自身の init 関数の戻り値。
  = KO のロード自体は成功(AGENTS.md コア目標「KSU KO を読み込めるように」は達成)。
- 注意: exploit はカーネル状態を書き換える(selinux off 等)ので 1ブート1回。adb 連打はリブートを招く。
- 残課題(別レイヤー): KernelSU の init が -EPERM を返す理由。候補:
  (a) KernelSU の互換性/マネージャ検査、(b) strip した alternatives や変換した ADRP/codetag が
  init コードに影響、(c) 遠方ロード起因。→ KO の init コード(ksu_init)を解析する新フェーズ。
- 安定版 APK SHA-256: 30810C5C55E59046F5F49DA589C1F1736162C45BB5EE5E9338467D8B5F8D840C

## 2026-11-29 03:30 KO init 解析完了＋現ブロッカー再確定(complete_formation)
- adb 自動化で KO を ksud から抽出(libksud_universal.so を push→extract-binary)、デバッグ
  シンボル付き ksu_orig.ko(7.5MB)を取得・静的解析。
- init 本体 = kernelsu_init(init_module)。唯一エラーで abort する sub-init は
  ksu_selinux_inode_init → ksu_btf_field("lsm_blob_sizes","lbs_inode")。これは
  bpf_get_btf_vmlinux + btf_find_by_name_kind で vmlinux BTF からフィールドオフセットを解決。
  失敗時の戻り値は -2(ENOENT)/-22(EINVAL) のみ(-1 ではない)。→ これは「将来の第2ブロッカー」。
- ★現ブロッカー再確定★(reloc-hit 実機, kmsg grep に KernelSU 追加後):
  relocations 通過・finit errno=1・mod=0 だが "welcome to KernelSU v41140" が dmesg に無い。
  → kernelsu_init 未実行 = do_init_module 未到達。module_enable_rodata_ro_after_init(probe
  登録 add=95)も未発火。→ EPERM は complete_formation 内のサイレント -1(do_init_module 説も外れ)。
  resolve 訂正: 0x56b224=mod_tree_remove_init, 0x56a8a4=module_enable_rodata_ro_after_init。
- 消去済み(complete_formation の -1 候補): notifier(空), parse_args(""→NULL), printk付き経路
  (namespace/exports protected/no-flags は dmesg に無い=未到達), mod_sysfs_setup(-ENOMEM/-EEXIST)。
  → サイレント -1 の正確な発生箇所は未特定(NOKPROBE 領域 + cred フレーク + 連続実行リブートで
  ランタイム診断が困難)。
- 運用知見: exploit は1ブート1回(カーネル状態書換が累積→連続実行でパニック/リブート)。
  cred フレーク率が高く reloc 到達は ~1/10。adb 連打は非推奨。
- 現APK SHA-256: 3D4C78B968492165D57538E71D8D344378275AEB3A7378E010B2E9E0262C2D4E

## 2026-11-29 04:00 ★第2フック特定＆disarm実装★ vivo module-stage kprobes
- 確認済み(実機, kprobe_table 全64バケット走査): vivo は74個の kprobe を仕込んでおり、
  そのうちモジュール公開段に ARMED な blocker kprobe が3つ(同一 pre_handler 0x..3b0248):
    * mod_sysfs_setup   (complete_formation で最初に発火 = silent -EPERM の正体)
    * do_init_module
    * module_enable_rodata_ro_after_init
  (load_module は pre=0 で既に disarm 済み。capable/mod_tree_remove_init は別 handler 0x..3fe418)
- 実装: dkt_find_kprobe を全バケット走査+/proc/kallsyms 名前解決に拡張し、上記3関数の
  pre_handler スロット(node+0x40)を rep->targets に追加。parent が既存機構(run_plant mode=0)で
  zero 化。実機で [kp2] DISARM×3 を確認(disarm=3)。
- 未検証: reloc 到達回(cred が効いた回)でモジュールが complete_formation を通過し
  kernelsu_init に到達するか。自動化では cred フレーク(~0/12)で reloc 到達が取れず、
  連続実行でリブートも発生。手動実行での検証が必要。
  期待: disarm 成功なら errno が 1→(BTF の)2/22 に変化、または "welcome to KernelSU" が出る。
- 現APK SHA-256先頭: D855F4C1 (installed)
- 到達すれば残りは KernelSU init の BTF 問題(lsm_blob_sizes.lbs_inode 解決)。

## 2026-11-29 05:00 第2フック disarm 実装修正(動作確認済)・検証は手動待ち
- 判明: exploit の hook disarm は dkt_find_kprobe([kp]経路, HOOKS_GATE)で行われ、parent は
  gate側 6483-6494 で rep.targets を全 zero して 'G' ack で finit を gate する。
  leak_hook_targets([hook])は呼ばれていなかった(誤って一時移動→戻した)。
- 修正: (1) child_report.targets[6]→[16] (スロット不足回避), (2) dkt_find_kprobe に
  module-stage 3関数(mod_sysfs_setup/do_init_module/module_enable_rodata_ro_after_init)の
  pre_handler スロット追加を復活。
- 実機確認: [kp2] DISARM×3 かつ parent [hd] zero kprobe が zerokp=3(時に6)で発火
  = 3つの blocker pre_handler が zero されている(disarm 機構は正常動作)。
- 未検証: reloc 到達回(cred 保持)でモジュールが complete_formation を通過するか。
  デバイスが連続実行で頻繁にリブート(累積破損)、cred フレーク ~1/10 で reloc 到達が取れず。
  → 手動の1ブート1回実行で検証が必要。
  期待: disarm 成功なら errno 1→(kernelsu_init BTF の)2/22 変化 or "welcome to KernelSU" 出現。
- 現APK: installed(targets[16]版)。

## 2026-11-29 05:40 第2フック pre_handler zero では無効化できず(要追加調査)
- 実機確認: reloc 到達回で [kp2] DISARM×3 + [hd] zero kprobe×3 が発火(pre_handler zero は
  実行されている)が、依然 errno=1 / mod=0。
- post_handler を dump: mod_sysfs_setup/do_init_module/module_enable_rodata_ro_after_init とも
  post=0。→ 戻り値書き換えは post_handler 経由ではない。pre_handler(0x..3b0248)を zero しても
  ブロックが止まらない。
- 推定: これらは load_module フック(pre_handler zero で disarm 成功)とは異なる機構:
  (a) 最適化 kprobe の custom detour buffer が直接 -EPERM を返す(pre_handler を経由しない)
      → zero では無効化できず、元命令復元 or detour パッチが必要。
  (b) または真の blocker は別の kprobe/LSM(これら3つは監視のみ)。
- 制約: デバイスが連続実行で頻繁リブート(/data/local/tmp のログも消える場面あり)、cred フレーク
  ~1/10 で自動検証が困難。
- 到達点(確定): カーネルのモジュールローダ(relocation まで)は突破、load_module の hks-dfd kprobe は
  disarm 済。残りは complete_formation 段の vivo kprobe 機構(pre zero で無効化できない)と、
  その先の KernelSU init BTF。
- 次の手候補: kprobe flags を dump して最適化/ftrace 判定、または元命令復元での disarm、
  あるいは blocker を別途特定(全 kprobe の pre_handler 分類)。

## 2026-11-29 16:01 kprobe機構調査: pre_handlerゼロ化の実効性を検証
- module-stage kprobe (mod_sysfs_setup/do_init_module/module_enable_rodata_ro_after_init) の pre_handler をゼロ化しても errno=1 のまま。実際にゼロが乗っているか再読込で確認するためのログを追加
- 変更: plant_core.inc の dkt_find_kprobe に g_mstage_slot[8]/g_mstage_n を追加し DISARM 対象スロットを記録。gate ack ok の直後で各スロットを rd_u64 して [verify] mstage slot=.. now=.. を出力（親のゼロ書き込みが反映されたか確認）
- APK: app-release.apk SHA-256=45C1DF8F0ED1D10FD49796DF9A1C7A6E44D7478F0DEC3EFAD3B2DE0113EE0A5E
- 次にやること: 端末で実行し [verify] mstage の now 値を確認。now=0 ならゼロ化は成功しておりkprobe機構側（optimized/ftrace detour等）の問題、now≠0 ならゼロ書き込み自体が失敗

### 検証結果 (16:07)
- 確認済み: 変更はビルド成功・正しい位置に配置。exploit実行で挙動は従来通り（finit=-1 errno=1）、壊していない
- 確認済み（重要）: 実行ランで `[kp] load_module=0 kprobe_table=0` → dkt_find_kprobe が line2238 の kallsyms ガードで早期 return。DISARM ループも新規 [verify] も未実行。[verify] 出力は観測できず
- 原因（推測）: dkt_ksym は /proc/kallsyms を読むが、fake-cred child では kptr_restrict によりアドレスが全ゼロ表示 → kprobe_table 解決=0。module-stage disarm 経路自体が到達不安定（前セッションで DISARM×3 が出たのは kallsyms が読めたラン）
- ボタン実行 再試行で端末がリブート（復帰済み）。繰り返し実行でカーネル状態破損
- 次にやること: dkt_ksym を /proc/kallsyms 依存ではなく boot.img 静的 VA + KASLR slide で kprobe_table を解決するよう変更し、disarm 経路を安定化する。そうすれば [verify] も毎回観測できる

## 2026-11-29 16:20 kprobe_table/load_module を静的VA+slide解決に変更
- 変更理由: dkt_ksym(/proc/kallsyms)は fake-cred child で全ゼロ表示→kprobe_table=0 で disarm 経路が到達不安定だった
- K61821X_plant.c: profile に kprobe_table / load_module_kp フィールド追加。dpd2605 = kprobe_table 0xffffffc082970e40, load_module entry 0xffffffc0805669e4 (README load_module+8 の -8)
- plant_core.inc dkt_find_kprobe: lm/kt を静的VA+g_child_slide優先で解決(src=static/kallsyms をログ)。kallsyms フォールバック維持
- DISARM ループ: module-stage 3関数(mod_sysfs_setup 0xffffffc08056be20 / do_init_module 0xffffffc080569788 / module_enable_rodata_ro_after_init 0xffffffc08056a8a4, base 0xffffffc080000000+slide)を kaddr 静的一致で検出。kallsyms 名前一致も残置
- APK SHA-256=4FF215620A7CDA1860138D1D4197EB994DE87A58175B9B93E56F77622967985D
- 次: 端末で実行し [kp] src=static / [kp2] DISARM×3 src=static / [verify] mstage now=0 を確認

### 検証(16:21) 状況: デバイス連続リブートでログ捕捉不可
- 新ビルドでは ボタン実行 実行後に端末が早期リブート(up 0-1min を複数回観測)。旧ビルド(16:03)は完走していた
- /sdcard/shark-kp.log(logf常時書込)が生成されず = logf のファイル書込が kplant の早期コンテキストで失敗、またはリブートが logf 到達前に発生
- shark-late-load.log も 16:03 のまま更新なし = 新ランは late-load 未到達でリブート
- 示唆(推測): 静的VA解決+module-stage disarm 書込が実際に発火し、ARMED kprobe の pre/post_handler ゼロ化がカーネルを不安定化→リブート の可能性。ただしログ未捕捉のため未確定
- APK SHA先頭: C4EA2AB7(durable log版) / 直前 4FF21562
- 判断待ち: (a) 早期リブート原因の切り分け(post_handlerゼロ化を外す等、書込を減らした診断ビルド)、(b) 手動1回実行でリブート前にアプリ内 Logs→Probe を読む、(c) ログ出力先を /data/local/tmp に変更して耐リブート化

## 2026-11-29 16:40 ★切り分け結果★ リブート原因は disarm 書込ではなく「常時走る kprobe_table 走査の読取」
- 確認済み(診断ビルドで段階的に書込を無効化し実機検証):
  * cred-FAIL 回はリブートしない(kprobe 処理に到達しないため)
  * cred-SUCCESS 回は g_mstage_disarm=0(module-stage + load_module の全 disarm 書込OFF)でもリブート
  → リブートは新規 disarm 書込が原因ではない
- 旧ビルド(kallsyms kt=0 で dkt_find_kprobe 早期return)はリブートせず finit errno=1 まで完走していた。
  新ビルドは static kt が常に非ゼロ → 64バケット kprobe_table 走査が毎回実行される。
  走査の rd_u64 チェーン追跡(node ポインタのderef)が不正/未マップのカーネルアドレスを読んで
  fault→リブート、が最有力(=static kt/slide が誤り、または走査のポインタ検証不足)
- walk-disabled 診断ビルド(g_kp_walk=0: lm/kt とバケット先頭のみ読んで return、チェーン追跡なし)は
  リブートせず。ただし本セッションは cred プラントが6回連続 PLANT_FAIL(デバイス負荷5-8で
  タイミング依存のUAFが成立せず)で、cred-SUCCESS 回の [kp] src=static / diag buckets を捕捉できず
- 耐リブートログ(/data/local/tmp・/sdcard)は plant プロセスの制限 namespace で書込不可=不採用
- 現状インストール: walk-disabled 診断ビルド(リブート安全)。手動で ボタン実行 を cred 成功まで
  繰り返せば [kp] load_module=.. kprobe_table=.. src=static slide=.. / [kp] diag buckets nz=.. kernel_ptr=.. が
  アプリ内Logs→Probe に出る。kernel_ptr 件数が妥当(74前後の kprobe 由来)なら static kt は正しく、
  リブート原因はチェーン走査のポインタ検証不足と確定 → walk にポインタ健全性チェックを追加して再有効化
- 診断フラグ(plant_core.inc): g_mstage_disarm, g_kp_walk(共に0=診断)。本番は両方1に戻す

## 2026-11-29 16:46 walk にポインタ検証(kp_valid)追加・walk 再有効化。実機確認は cred フレークで保留
- 変更(plant_core.inc):
  * kp_valid(p): カーネルVA(>=0xffffff00_00000000)かつ 8byte アライン、~0ULL 除外。不正ポインタを追跡しない
  * 最初のバケット走査・集約リスト走査・64バケットダンプの全ループ条件を kp_valid(n/e) に置換
  * g_kp_walk=1 に戻し walk 再有効化。g_mstage_disarm=0 は維持(検出ログのみ、disarm 書込なし)
- 技術メモ: rd_u64 は tracefs の capable kprobe @addr フェッチ=カーネル安全読取(copy_from_kernel_nofault相当)で
  不正アドレスでも fault しない。ただし rd_u64 毎に finit_module(-1)+kprobe create/delete が走るため、
  数百回の churn が cred-success の不安定を悪化させうる。kp_valid でガベージchainを早期終了し呼出数を削減
- 実機確認(保留): 本セッションは cred プラントが7回連続 PLANT_FAIL(デバイス高負荷+劣化、途中で自然リブートも)。
  cred-SUCCESS 回が取れず、堅牢化walkのリブート有無・[kp2] total kprobes(≈74期待)を確認できず
- 現状インストール: 堅牢化walk版(g_kp_walk=1, g_mstage_disarm=0)
- 次(デバイス休止後・手動推奨):
  1. ボタン実行 を cred 成功まで実行し Logs→Probe で [kp] src=static slide=.. と [kp2] total kprobes=.. を確認
  2. total≈74 かつリブート無しなら static kt 正常＆堅牢化walk OK → g_mstage_disarm=1 に戻して disarm 本番検証
  3. もしリブートするなら、rd_u64 をバッチ化(rd_batch は最大32アドレス/回)して finit_module 呼出を削減

---

## 2026-11-29 FAIL=cred / child report missing の根本原因特定（g_prof NULL deref）

### 目的
- `FAIL=cred REASON=cred` + `[!] child report missing (n=0 wait=0 status=0)` の原因を特定する
- `[kp] load_module=... src=static` が一切出ない理由を確定する

### 分かったこと（確認済み・コード読解で確定）

**cred chain 自体は全成功している**
- 全 stage が `write mode=... target=...` まで到達（real_cred / real_cred_uid / fake_cred / selinux / fake_uid / vr_sys_exit / kptr_restrict / sig_enforce）
- `[child] wake ok` → 子は SIGKILL されていない
- `PROBE_KERNEL` / `PROFILE_61821X` は dpd2605 の 6.18.21 で一致。`holder=t61269-hold` は
  `prctl(PR_SET_NAME)` の固定ラベル（plant_core.inc:1314 他）で、カーネル不一致の指標ではない

**根本原因: 再 exec された子プロセスで `g_prof` が NULL のまま `dkt_find_kprobe()` が参照する**
1. 子は `leak_cred` 内で `execve("/proc/self/exe", {"wait", "fake"})`（plant_core.inc:5638）
2. `main()` は `argv[1]=="wait"` なら 6155-6168 で即 `wait_child_main()` に return
   → `probe()` / `profile_check()`（1405）を通らない
   → `K61821X_plant.c:89` の `static const struct k61821x_profile *g_prof` は **NULL**
3. 子は `direct_gate_word()` を完走（`[hd] g_off=0x140 ... gword=...` まで出力。ここは
   `g_gate_modules` / `g_child_slide` をパイプ経由で受け取るので g_prof 不要）
4. 続く `dkt_find_kprobe()` の先頭 plant_core.inc:2276
   `if (LOAD_MODULE_KP_STATIC && KPROBE_TABLE_STATIC)` が
   `g_prof->load_module_kp` / `g_prof->kprobe_table` を展開（K61821X_plant.c:112-113）
   → **NULL 参照で SIGSEGV**。2288 の `logf("[kp] ...")` より手前なので [kp] 行が1行も出ない
5. 子の死で fd 4 が閉じ、親の `read(st_fd)` が 0（EOF）→ `child report missing`
   → `rooted` が立たず `fail_exit("cred")`（6659-6660）

**`wait=0 status=0` の説明**: プロセス終了処理は fd クローズ（exit_files）が
親への通知（zombie 化）より先。親の read が先に EOF を見て `waitpid(WNOHANG)` がまだ 0 を返す競合。
→ 子が死んでいないことの証拠ではない

**傍証**: 2行の log（17:58 / 18:33）いずれも `[hd] g_off=` の直後に `child report missing` で
完全に同じ位置で落ちている。plant1 の burst 成否（1回目 29ms 成功 / 2回目 14057ms chase 失敗→retry）
とは無関係に同じ結果 → タイミング問題ではなく決定的なバグ

**補足（確認済み）**
- 子から到達する profile マクロは 2276/2278/2279 の2個のみ。他の `*_STATIC` は全て親側（g_slide 併用）
- `g_mstage_disarm = 0`（plant_core.inc:2240）なので、クラッシュを直しても今回は検出ログのみで
  pre_handler のゼロ化は行われない（想定どおり）
- stdout は `logf` が `fwrite` + `fsync(STDOUT_FILENO)` で、stdio バッファを flush していない
  （plant_core.inc:281-282）。そのため app の Logs のタイムスタンプと行順は信頼できず、
  fork 時のバッファ複製で末尾が2重に出る。確実な記録は `/data/local/tmp/shark-kp.log`

### 変更したファイル
- なし（原因特定のみ。コード変更は未実施）

### 次にやること（修正案）
1. `plant_core.inc:6442` の `ex[5]` を `ex[7]` に拡張し、
   `LOAD_MODULE_KP_STATIC + g_slide` と `KPROBE_TABLE_STATIC + g_slide` を追加で送る
   （親側は g_prof があるので展開可能。`g_gate_modules` を渡しているのと同じ理由・同じ手口）
2. `plant_core.inc:5830` の子側 `ex[5]` を `ex[7]` にし、
   新規グローバル `g_child_lm_kp` / `g_child_kt` に格納
3. `dkt_find_kprobe()` 2276-2281 を profile マクロではなく
   `g_child_lm_kp` / `g_child_kt`（既に slide 加算済み）を使うよう変更。
   `g_child_slide` の二重加算をしないこと
4. 保険として 2276 を `g_prof && LOAD_MODULE_KP_STATIC && ...` でガード（他エンジン向け）
5. 再ビルド → `.so` コピー → APK。期待ログは
   `[kp] load_module=... kprobe_table=... src=static slide=...` と `[kp2] total kprobes=74` 付近

## 2026-11-29 g_prof NULL deref 修正（kprobe VA を親からパイプで渡す）

### 目的
- 再 exec された子で `dkt_find_kprobe()` が `g_prof->...` を参照して SIGSEGV する問題を直す
- `[kp]` / `[kp2]` ログが出るようにして module-stage kprobe の検出結果を見る

### 変更したファイルと理由

**`exploit/src/plant_core.inc`** のみ（4箇所）

1. 新規グローバル `g_child_lm_kp` / `g_child_kt` を `g_child_slide` の直後に追加
   - 子は profile を持たないので、親が slide 加算済みの VA を渡すための置き場
2. `#ifndef LOAD_MODULE_KP_STATIC` / `#ifndef KPROBE_TABLE_STATIC` のフォールバック `0ULL` を
   `CRED_SITE_LOW21` の fallback ブロック直後に追加
   - 親の受け渡しコードは DIRECT_FINIT_MODULE ガード外にあるため、
     これらを定義しない他エンジン（K61269 / K61821P 等）でもコンパイルできるようにする
3. 親→子の `ex[5]` を `ex[7]` に拡張（`if (g_fake_stage)` ブロック）
   - `ex[5] = LOAD_MODULE_KP_STATIC + g_slide`、`ex[6] = KPROBE_TABLE_STATIC + g_slide`
   - 0 のときは 0 を送る（子側でフォールバック判定）
4. 子側の `ex[5]` 受信を `ex[7]` にして `g_child_lm_kp` / `g_child_kt` に格納
5. `dkt_find_kprobe()` の解決順を変更
   - 1st: パイプ値（slide 加算済みなので **二重加算しない**）
   - 2nd: `g_prof && LOAD_MODULE_KP_STATIC && KPROBE_TABLE_STATIC` のとき従来の静的 VA + slide
   - 3rd: `dkt_ksym()` フォールバック

動いている経路（gate 除去、KO バインド、親の保持、早期 panic 解除、direct finit_module）は未変更。

### ビルド確認（確認済み）
- `cargo build --release --target aarch64-linux-android --no-default-features --features k61821x` 成功
- バイナリ検証: `PROFILE_61821X` あり / `PROFILE_61269` なし / `gcea11336439a` あり
- `libk61821x.so` へコピー済み → `gradlew assembleRelease` 成功

### APK SHA-256
`9F2C0BB9D79AEA7B379608DB156DA0BED50BC54788C53EC880E6F17DC1D8676B`
（app/app/build/outputs/apk/release/app-release.apk, 18,252,664 B）

### 次回ログで確認すること
1. `[kp] load_module=0x... kprobe_table=0x... src=static slide=0x...`
   - `src=static` で出れば修正成功。lm/kt は `0xffffffc0805669e4` / `0xffffffc082970e40` + slide
2. `[kp2] total kprobes=...` — 74 前後なら kprobe_table の VA が正しい（0 や異常値なら VA か slide 誤り）
3. `[kp2] DETECT mod_sysfs_setup / do_init_module / module_enable_rodata_ro_after_init src=static`
4. `[+] child report stage=2 uid=0 euid=0` が出て `FAIL=cred` が消えること
5. リブートしないこと（堅牢化 walk と static kt が安全か）

### 次にやること（結果次第）
- `total≈74` でリブート無し → `g_mstage_disarm = 1`（plant_core.inc）に戻して disarm 本番を検証
- まだリブートする → `rd_u64` のバッチ化（`finit_module(-1)` 呼び出し削減）に進む
- `[kp]` が出ない / 別箇所で落ちる → `/data/local/tmp/shark-kp.log` を pull して確認
  （stdout は stdio バッファ未 flush のため app の Logs は順序が信頼できない）

## 2026-11-29 g_prof 修正の実機検証 → cred/kp/disarm 成功、finit_module は EPERM 継続

### 分かったこと（確認済み・実機ログ）

**修正は成功。cred chain と kprobe 解決は完走、リブートなし**
- `[kp] load_module=0xffffffd65b5669e4 kprobe_table=0xffffffd65d970e40 src=static slide=0x15db000000`
  → 静的 VA + slide が正しい（SIGSEGV 解消）
- `[kp2] total kprobes=70` → kprobe_table の VA は妥当
- `[kp] bucket=24 node=0xffffff88a877be80` / `node addr=...5669e4 pre=...5b0248`
  → load_module の kprobe を特定、aggr 2件も列挙
- `[hd] zero gate_addr=0xffffffd6571e280a` → `[hd] gate ack ok`
- `[+] child report stage=2 uid=0 euid=0 setuid(0)=0` → **FAIL=cred 解消**
- `[load] bound=227 live=227 missing=0`、`fix_modversions ... newlen=680360`、`pre_finit len=680360` まで到達

**残課題: `[load] direct finit_module=-1 errno=1`（EPERM）**
- `[lg] fired lines=0 (trace got=515)` ← **決定的**
  - `module_sig_check` / `module_patient_check_exists` / `check_modstruct_version` /
    `module_frob_arch_sections` / `module_finalize` / `apply_relocate_add` /
    `mod_sysfs_setup` / `do_init_module` に kprobe 登録成功（add=正数）しているのに
    **1つも fire しない**
  - → EPERM は `load_module()` 本体に入る前に返っている
- `may_init_module()` の2条件は両方クリア済み（確認済み）
  - `cap_test fd=-1 rc=-1 errno=9` / `CapEff: 000001ffffffffff` → capable(CAP_SYS_MODULE)=true
  - `[diag] pre-finit kptr=0 perf=-1 moddis=0` → modules_disabled=0
- `init_module` フォールバックも errno=1
- `module_layout crc=0x60801db3 (want 0x60801db3)` 一致 → modversions は原因でない
- `/sys/kernel/security/lockdown` なし（errno=2）、`sig_enforce_param` なし（errno=2）
- hooks_defend の auth sysfs は全て書き込み不可
  （`unlocked` / `vroot_authed` / `em_authed` / `rem_authed` wr=-1 errno=1）
- gate word ゼロ化後も `[hd] after m0=0xdeadbeef g140=0x1 g148=0xb03000000000000`
  → g140 が 1 に戻っている（再武装か、ゼロ化位置が実際のゲートではない）

### 推測（未確認）
- EPERM の発生点は `init_module_from_file()` / `idempotent_init_module()` 内、
  `load_module()` 呼び出し前の LSM フック（`security_kernel_load_data` または
  `security_kernel_read_file`）。hooks_defend の kprobe は load_module に付いているが、
  deny しているのは別経路の LSM フック側という読み
- 次は `security_kernel_load_data` / `security_kernel_read_file` /
  `security_hook_heads` の該当 first ポインタに [lg] プローブを張って発火点を確定するのが最短

### 変更したファイル
- なし（検証のみ。APK は `9F2C0BB9D79AEA7B379608DB156DA0BED50BC54788C53EC880E6F17DC1D8676B`）

### 次にやること
1. `[lg]` のプローブ対象に `init_module_from_file`, `idempotent_init_module`,
   `security_kernel_load_data`, `security_kernel_read_file`, `may_init_module` を追加して
   どこまで到達しているかを確定する
2. 発火点が LSM なら `security_hook_heads` の該当リスト head をゼロ化（親の stage_write）
3. `g_mstage_disarm = 1` の検証は EPERM 解決後（現状 kprobe は fire していないので無意味）

## 2026-11-29 [lg] プローブ追加（load_module 手前の EPERM 発火点を特定する）

### 目的
- `[lg] fired lines=0` + `finit_module=-1 errno=1` から、EPERM が `load_module()` 本体より
  手前（finit_module syscall glue / LSM フック）で返っていると判断
- その区間にプローブを張って発火点を確定する

### 変更したファイルと理由

**`exploit/src/plant_core.inc`**（3箇所）

1. `DIAG_SYM[]` に index 19-29 を追加（既存 0-18 は未変更）
   - `__arm64_sys_finit_module` / `__arm64_sys_init_module`
     … liveness bookend。これが発火しなければ捕捉側（tracing_on / instance）の問題で、
     ローダの問題ではないと切り分けられる
   - `idempotent_init_module` / `init_module_from_file` / `may_init_module`
   - `kernel_read_file`
   - `security_kernel_read_file` / `security_kernel_post_read_file`
     / `security_kernel_load_data` / `security_kernel_post_load_data`
     … LSM フック（EPERM の第一候補）
   - `load_module`（entry + `r:` retprobe）→ `rv=$retval` で実際のエラーコードが取れる
   - 存在しない / inline されたシンボルは `add=-1 errno=22` になるだけで無害
2. `diag_resolve()` の `int idx = 19 + i;` を `int idx = DIAG_NF + i;` に変更
   - DIAG_SYM が 19→30 件に増えたため、静的プローブと動的プローブで lgN/lrN 名が衝突する
3. `diag_read()` のクリーンアップループを `DIAG_NF` → `DIAG_NF + 6` に変更
   - 動的プローブ（旧 19+）が ENABLED のまま残ると、次回の `-:lgN` が EBUSY、
     続く `p:lgN` が EEXIST で失敗する

動いている経路（cred chain、gate 除去、KO バインド、親の保持、direct finit_module）は未変更。

### ビルド確認（確認済み）
- cargo build 成功、バイナリに `__arm64_sys_finit_module` / `security_kernel_read_file`
  / `may_init_module` / `security_kernel_post_load_data` の文字列あり
- `PROFILE_61821X` あり / `PROFILE_61269` なし
- `gradlew assembleRelease` 成功

### APK SHA-256
`4F22E2D3EA1FF5D6CD3A39DC818C060FBCA10742F7AD89934468C4E58325D082`

### 状況
- `adb install -r` が `INSTALL_FAILED_ABORTED: User rejected permissions` で2回失敗
  （端末側のインストール確認ダイアログ待ち）→ 未インストール

### 次回ログで確認すること
`[lg]` セクションのみ見ればよい。判定基準:
1. `__arm64_sys_finit_module` が **発火しない** → 捕捉側の問題（tracing_on / lgd instance）。
   プローブ結果ではなく捕捉の修理に戻る
2. 発火するが `may_init_module` で止まる → cap か modules_disabled（ただし両方クリア済みなので
   vendor の capable フック側を疑う）
3. `security_kernel_read_file` / `security_kernel_load_data` が発火して
   `rv=0xfffffffff...ff` (-1) → **LSM フックが deny で確定**
   → 次手は `security_hook_heads` の該当リスト head を親の stage_write でゼロ化
4. `load_module` の `rv` が取れれば、それが EPERM の最終的な出どころ
- 追記: 端末でダイアログ許可後に `adb install -r` 成功。lastUpdateTime=2026-11-29 18:54:46
  （APK `4F22E2D3EA1FF5D6CD3A39DC818C060FBCA10742F7AD89934468C4E58325D082`）

## 2026-11-29 EPERM の発火点確定 → load_module は kprobe で丸ごとスキップされている

### ログの場所（確認済み・重要）
- 実ファイルは **`/data/local/tmp/shark-run.log`**。`shark-kp.log` は存在しない
  （アプリが `PYB110_LOGFILE` で上書きしているため、logf のデフォルトパスは使われない）
- `/sdcard/shark-late-load.log` は file_log の出力（別物）
- 抽出コマンド:
  ```powershell
  adb -s 403G9M037U692Y0 pull /data/local/tmp/shark-run.log "C:\Users\hosig\Desktop\shark-run.log"
  Select-String -Path "C:\Users\hosig\Desktop\shark-run.log" -Pattern '^\[lg|direct finit_module|init_module=' | ForEach-Object { $_.Line }
  ```

### 分かったこと（確認済み・プローブ発火ログ）

捕捉は生きている（bookend が発火）。発火した8行:
```
lg19: __arm64_sys_finit_module+0x0
lg24: kernel_read_file+0x0
lg25: security_kernel_read_file+0x0
lr25: <- security_kernel_read_file rv=0
lg26: security_kernel_post_read_file+0x0
lr26: <- security_kernel_post_read_file rv=0
lr24: __arm64_sys_finit_module+0x204 <- kernel_read_file rv=680360
lr19: invoke_syscall+0x58 <- __arm64_sys_finit_module rv=-1
```

**確定した事実**
1. `may_init_module()` は通過（kernel_read_file まで到達している）
2. LSM は両方 **allow**（`security_kernel_read_file` rv=0、`security_kernel_post_read_file` rv=0）
   → 当初の LSM 犯人説は **否定**
3. `kernel_read_file` が rv=680360 を返す（KO 全体を読めている）
4. `module_sig_check`(lg0) は **一度も発火しない** → `load_module()` に **入っていない**
5. それでも syscall は rv=-1 (EPERM) を返す

**結論（確認済みの事実からの唯一の整合的解釈）**
`load_module()` は kprobe の pre_handler に `instruction_pointer_set()` で
関数ごとスキップされ、x0=-EPERM を入れて return 1 されている（kprobe による関数ハイジャック）。
だから load_module 内部のどのプローブも発火せず、LSM も通り、EPERM だけが返る。

**犯人の pre_handler（確認済み・アドレス特定済み）**
```
[kp] node addr=0xffffffd65b5669e4 pre=0xffffffd65b5b0248   ← aggr_pre_handler（カーネル）
[kp] aggr entry=0xffffffd6571e2350 pre=0xffffffd65b5b144c   ← カーネル text（kretprobe dispatcher）
[kp] aggr entry=0xffffffd6571e22d8 pre=0xffffffd6571cf144   ← 0x...571c.... = hooks_defend のモジュール text
```
3つ目が vendor のハンドラ。`[kp] kprobe targets=0` は `g_mstage_disarm = 0` のため
ゼロ化対象をキューしていないだけ。

### 次にやること
- `plant_core.inc` の `static int g_mstage_disarm = 0;` を `1` にする（1行）
  → `dkt_find_kprobe()` が `node+0x40` と各 aggr entry の `+0x30` を rep.targets に積み、
    親の DIRECT_FINIT_MODULE ブロックが stage_write でゼロ化 → kprobe が no-op 化して
    `load_module()` が本来の経路で実行される見込み
- 期待ログ: `[hd] zero kprobe pre=0xffffffd6571e22d8` 等が3件、
  その後 `[lg] lg0: module_sig_check` が **発火する**（= load_module に入った証拠）、
  `[load] direct finit_module=0`
- 注意: NULL pre_handler はカーネル側で `if (p->pre_handler)` 判定されるので no-op で安全。
  ただし 3件まとめてゼロ化するため load_module 上の kretprobe も無効化される

## 2026-11-29 g_mstage_disarm = 1 有効化（load_module kprobe の pre_handler をゼロ化）

### 変更したファイルと理由
- **`exploit/src/plant_core.inc`** 1箇所のみ
  - `static int g_mstage_disarm = 0;` → `= 1;`
  - 理由: 直前の [lg] 捕捉で「load_module に入っていないのに syscall が -EPERM を返す」ことが
    確定したため、pre_handler のゼロ化は診断ではなく本命の対処になった
  - 効果: `dkt_find_kprobe()` が `node+0x40`（aggr_pre_handler）と各 aggr entry の `+0x30` を
    `rep.targets` に積み、親の DIRECT_FINIT_MODULE ブロックが `stage_write` でゼロ化する
- 他は未変更（cred chain / gate 除去 / KO バインド / 親の保持 / direct finit_module）

### ビルドとインストール（確認済み）
- cargo build 成功 → `libk61821x.so` にコピー → `gradlew assembleRelease` 成功
- APK SHA-256: `8366104EAF297378668B64E4047308A059E2EEE113269EB2B4835CBD56CE1111`
- `adb install -r` 成功

### 次回ログで確認すること（`^\[hd\] zero kprobe|^\[kp\]|^\[lg|direct finit_module` で足りる）
1. `[kp] kprobe targets=3`（0 のままならゼロ化対象が積まれていない）
2. `[hd] zero kprobe pre=0xffffffd6571e22d8` 等が3件 + `[+] stage kp0/kp1/kp2 ... mode=zero`
   - 特に `0xffffffd6571e22d8 + 0x30`（hooks_defend 本体のハンドラ）が落ちていること
3. **`[lgT] ... lg0: module_sig_check` が発火する** ← load_module に入った決定的証拠
4. `[load] direct finit_module=0` → ロード成功
5. `[load] mod=1` と `/sys/module/kernelsu` の出現

### 失敗パターンと次手
- `targets=3` だが `lg0` 未発火 → ゼロ化が landed していない（`stage_write` の miss）か、
  スキップが pre_handler 以外（ftrace / optimized kprobe の `kp->ainsn`）で行われている
- `lg0` 発火して errno が別値（8=ENOEXEC 等）→ 本来の load_module 内の問題に移行。
  その時点で [lg] の 0-18 のプローブが活きる
- リブート → pre_handler ゼロ化が危険。`node+0x40` を外して aggr entry のみに絞る

## 2026-11-29 disarm 成功 → load_module に突入。ただし trace が 4KB で切れていて bail 点が見えない

### 分かったこと（確認済み）

**disarm は効いた（これが今回の最大の前進）**
- `[kp] kprobe targets=3` → `[hd] zero kprobe pre=` 3件
  （`0xffffff88a877bec0` = node+0x40、`0xffffffd6571e2380`、`0xffffffd6571e2308`）
- **`lg0: module_sig_check` が発火**し `lr0: (load_module+0x48 <- module_sig_check) rv=0`
  → **load_module に入った**。前回までの「kprobe で関数ごとスキップ」は解消
- 以降の進行も確認:
  | 関数 | 戻り | load_module 内オフセット |
  |---|---|---|
  | module_sig_check | 0 | +0x48 |
  | check_modstruct_version | 1 | +0x820 |
  | module_patient_check_exists | 0 | +0x89c |
  | module_frob_arch_sections | 0 | +0x934 |
  | module_patient_check_exists | 0 | +0xd28 |
  | apply_relocate_add | 0（×9以上） | +0x22f8 |
- load_module のサイズは 0x2d14。リロケーションループまで到達

**残課題と、その前に潰すべきログのバグ**
- `[load] direct finit_module=-1 errno=1` は継続。`module_finalize`(lg10) は発火していない
- ただし **`[lg] fired lines=34 (trace got=4030)`** で、最後の行が `lg12` の entry のみ（lr12 なし）
  → 4030 B は 4096 B 直下。`diag_read()` は tracefs の `trace`（seq_file）を
    **read() 1回**しか呼んでいないため、1 ページ分で打ち切られている（plant_core.inc の
    `got = read(fd, buf, (1u << 17) - 1)`）
  → **実行が止まったのではなく、ログが切れているだけ**。
    module_finalize 以降が発火していないかどうかは現時点では判定できない

**否定された仮説（確認済み）**
- LSM（`security_kernel_read_file` / `post_read_file` ともに rv=0）
- module notifier チェーン: plant_core.inc:6412 のコメントどおり
  `module_notify_list.head` が 0 = チェーンが空。`notifier_to_errno(NOTIFY_BAD) == -EPERM`
  という経路は存在しない
- `load_module` 自体へのプローブは EINVAL（lg29 add=-1 errno=22）。
  `load_module+0x....` の mid-function プローブも全て EINVAL なので、この関数は
  kprobe で直接は追えない → 呼び出し先（out-of-line callee）で挟むしかない

### 次にやること
1. **`diag_read()` の read をループ化**（これが最優先。1回 read では 4KB で切れる）
   - `while ((n = read(fd, buf + used, cap - used)) > 0) used += n;` に変更
   - これで module_finalize 以降が発火しているかが初めて判定できる
2. その上で、リロケーションループ〜module_finalize の窓を挟むプローブを追加
   - `post_relocation`, `add_kallsyms`, `flush_module_icache`,
     `check_export_symbol_versions`, `codetag_load_module`,
     `module_enable_text_rox`, `module_enable_rodata_ro`, `prepare_coming_module`
   - 既存の `module_finalize`(10) / `complete_formation`(11) / `module_enable_rodata_ro_after_init`(31)
     / `mod_sysfs_setup`(32) / `do_init_module`(33) と合わせて窓が閉じる
3. 発火した最深の関数、または rv が負の関数が bail 点

## 2026-11-29 trace の read ループ化 + リロケーション〜finalize の窓を挟むプローブ追加

### 変更したファイルと理由

**`exploit/src/plant_core.inc`**（2箇所）

1. `diag_read()` の trace 読み出しをループ化
   - 旧: `got = read(fd, buf, (1u << 17) - 1);`（1回だけ）
   - 新: `while ((size_t)got < cap - 1) { n = read(...); if (n <= 0) break; got += n; }`
   - 理由: tracefs の `trace` は seq_file なので read() 1回では seq バッファ1回分（約4KB）
     しか返らない。前回の `got=4030` はこれで、apply_relocate_add ループの途中で
     ログが切れて module_finalize 以降が見えていなかった
   - 併せて出力の工夫:
     - 表示上限を 80 → 300 行に
     - `lg12`/`lr12`（apply_relocate_add、RELA セクション毎に発火）は先頭4件のみ表示し、
       残りは件数のみ `reloc_dropped=N` として報告。末尾（見たい部分）が押し出されるのを防ぐ
2. `DIAG_SYM[]` に index 30-38 を追加
   - `post_relocation`（add_kallsyms + module_finalize を包む）, `add_kallsyms`,
     `flush_module_icache`, `check_export_symbol_versions`, `codetag_load_module`,
     `module_enable_text_rox`, `module_enable_rodata_ro`, `module_enable_nx`,
     `prepare_coming_module`
   - 理由: `load_module` 自体は kprobe 不可（EINVAL）で `load_module+0x....` も全滅なので、
     リロケーションループ（+0x22f8）と module_finalize の間は呼び出し先で挟むしかない
   - `DIAG_NF` は 30 → 39。`diag_resolve` は `DIAG_NF + i`、`diag_fire` / cleanup は
     `DIAG_NF + 6` なので番号の衝突はなし（前回の修正が効いている）

動いている経路（cred chain / disarm / gate 除去 / KO バインド / 親の保持）は未変更。

### ビルドとインストール（確認済み）
- cargo build 成功。バイナリに `post_relocation` / `prepare_coming_module` /
  `codetag_load_module` / `reloc_dropped` の文字列あり、`PROFILE_61269` なし
- APK SHA-256: `F119CE67526B326CE8D8A268A3B82AAB6318CA461C0B507B9404208521FD7CFA`
- `adb install -r` 成功

### 次回ログで確認すること
抽出は `^\[lg|direct finit_module|\[load\] mod=` で足りる。
1. `[lg] fired lines=N reloc_dropped=M (trace got=...)` で got が 4030 を大きく超えること
   → 超えていなければ read ループ以外の原因で切れている
2. `lg12`/`lr12` の後に何が発火しているか。**最深の発火関数が bail 点の直前**
   - `post_relocation` が発火して `rv` が負 → その中（add_kallsyms / module_finalize）
   - `module_finalize`(10) が発火して rv=0、その後 `complete_formation` 系が無言 → 次の窓へ
   - `codetag_load_module` が負 → `.codetag.alloc_tags` の null 化が原因（KO 側で対処可能）
3. `rv=0xffffffffffffffff`（-1 = EPERM）を返している関数が犯人

## 2026-11-29 read ループ化で全 trace 取得 → bail 窓を complete_formation 末尾〜mod_sysfs_setup に確定

### 分かったこと（確認済み）

**read ループ化は成功**: `trace got=5752`（前回 4030 で頭打ち）、`reloc_dropped=22`。
apply_relocate_add 以降が初めて見えた。

**load_module の到達点（全て rv=0）**
| 関数 | rv | load_module 内 |
|---|---|---|
| module_sig_check | 0 | +0x48 |
| check_modstruct_version | 1 | +0x820 |
| module_patient_check_exists | 0 | +0x89c |
| module_frob_arch_sections | 0 | +0x934 |
| module_patient_check_exists | 0 | +0xd28 |
| apply_relocate_add ×24 | 0 | +0x22f8 |
| add_kallsyms | (entry のみ) | - |
| **module_finalize** | **0** | **+0x2398** |
| **module_enable_rodata_ro** | **0** | **+0x2580** |
| **module_enable_text_rox** | **0** | **+0x2598** |
| （以降 何も発火せず） | | |
| `lr19 __arm64_sys_finit_module` | **-1** | - |

→ **bail 窓は load_module+0x2598 〜 関数末尾（0x2d14）**。
`complete_formation` は inline（text_rox が load_module+0x2598 から戻っている）。

**この窓で armed 済みなのに発火しなかった関数（= bail はこれらより手前）**
- `codetag_load_module` (add=65)
- `module_enable_rodata_ro_after_init` (add=95)
- `mod_sysfs_setup` (add=57)
- `do_init_module` (add=55)

**armed できなかった関数（inline / blacklist, errno=22 EINVAL）**
- `complete_formation`, `post_relocation`, `flush_module_icache`,
  `check_export_symbol_versions`, `module_enable_nx`, **`prepare_coming_module`**
- `add_kallsyms` は errno=2 だが lg31 は発火している
  → 1回の write に `p:` と `r:` を並べているため、`p:` だけ成功して `r:` が ENOEXEC で失敗し、
    write() が -1/errno=2 を返していた。entry は登録されている（lr31 が無いのはこれが理由）

**disarm は同一 boot 内で永続**（重要）
- `[kp] node addr=... pre=0` / `aggr entry=... pre=0` ×2 → `kprobe targets=0`
- 前回ゼロ化したカーネルメモリがそのまま。再武装されていない。
  targets=0 でも load_module に入れるのはこのため（異常ではない）

**vendor kprobe の全体像（kptr_restrict=0 で名前解決できた）**
hooks_defend（pre が `0xffffffd6571c....`）が張っているのは**可視性/読み取り系だけ**:
`modules_open`, `kallsyms_open`, `kprobe_seq_start`, `module_sect_read`,
`write_enabled_file_bool`, `proc_dointvec_minmax_sysadmin`
別モジュール: `commit_creds` / `path_mount+0x244`（pre=0xffffffd657e11...）、
`security_task_prctl`（0xffffffd657fc6fa8）、`force_sig_fault`、他は blk/erofs/pm 系。
→ **モジュールロード経路（text_rox 以降）に vendor kprobe は無い**

### 推測（未確認）
1. `prepare_coming_module()` → `blocking_notifier_call_chain_robust(&module_notify_list, MODULE_STATE_COMING, ...)`
   が `NOTIFY_BAD` を返している。`notifier_to_errno(NOTIFY_BAD)` は 2 & ~STOP → 1-2 = **-1 = -EPERM**。
   printk を伴わない silent EPERM という観測に完全一致
   - 以前「module_notify_list.head が 0 でチェーンは空」と記録したが、
     head オフセットの読み違いの可能性があるので再確認が必要
2. あるいは ftrace ベースのフック（kprobe_table には現れない）

### 次にやること
`prepare_coming_module` は probe 不可なので、その**呼び出し先**を挟む。DIAG_SYM に追加:
- `blocking_notifier_call_chain_robust` ← 発火して rv=-1 なら推測1が確定
- `notifier_call_chain`, `ftrace_module_enable`, `klp_module_coming`
- `strndup_user`（`mod->args = strndup_user(uargs, ...)` も窓内）
- `module_bug_finalize`, `module_cfi_finalize`, `init_build_id`, `ftrace_module_init`

## 2026-11-29 complete_formation / prepare_coming_module の呼び出し先にプローブ追加 + arm ログ修正

### 変更したファイルと理由

**`exploit/src/plant_core.inc`**（2箇所）

1. `DIAG_SYM[]` に index 39-47 を追加
   - `blocking_notifier_call_chain_robust` ← **これが発火して rv=-1 なら COMING notifier が犯人で確定**
   - `notifier_call_chain`, `ftrace_module_enable`, `klp_module_coming`
     （= prepare_coming_module の呼び出し先。本体は EINVAL で probe 不可）
   - `strndup_user`（`mod->args = strndup_user(uargs, ..)` も窓内）
   - `module_bug_finalize`, `module_cfi_finalize`（complete_formation 末尾）
   - `init_build_id`, `ftrace_module_init`
   - `DIAG_NF` は 39 → 48。`diag_resolve` は `DIAG_NF + i`（48-51）なので衝突なし
2. `diag_arm()` の `p:` と `r:` を**別々の write に分離**
   - 旧: `"p:lgN sym\nr:lrN sym rv=$retval\n"` を1回の write で投入
     → `r:` 行が失敗すると write() が -1 を返すため、`p:` が成功していても
       `add=-1 errno=N` と記録され「armed されていない」と誤読していた
       （前回の `add_kallsyms add=-1 errno=2` なのに lg31 が発火した件の正体）
   - 新: `p:` を書いてから `r:` を別 write。ログも
     `add=<p の結果> errno=<p> ret=<r の結果> errno=<r>` の2系統に分離
   - `char rspec[256]` を追加、ループ内に `rwr/perr/rerr` を追加
   - `diag_resolve()` 側は同じ書き方だが実害が出ていないので今回は未変更

動いている経路（cred chain / disarm / gate 除去 / KO バインド / 親の保持）は未変更。

### ビルドとインストール（確認済み）
- cargo build 成功。バイナリに `blocking_notifier_call_chain_robust` /
  `klp_module_coming` / `strndup_user` / `module_cfi_finalize` / `ret=%d errno=%d` あり
- APK SHA-256: `1D367BAE224C5728B66CF4ADEA7396C0801B019227E491BA21FFF2A02CCBAAFD`
- `adb install -r` 成功

### 次回ログの判定基準
1. `[lg] NN <sym> add=.. errno=.. ret=.. errno=..` で、`p:` と `r:` のどちらが失敗したか分離して見える
2. trace の最後に何が発火しているか
   - `blocking_notifier_call_chain_robust` が rv=-1 → **COMING notifier が犯人で確定**。
     次手は `module_notify_list` の head を親の stage_write でゼロ化（= chain を空にする）。
     `notifier_head_off()` が既にあるのでオフセット算出に使える
   - `strndup_user` が負 → uargs の渡し方の問題（`""` を渡しているので要確認）
   - `klp_module_coming` が負 → livepatch 経路
   - どれも発火しないのに `lr19 rv=-1` → kprobe に見えないフック（ftrace 直接トランポリン）の線。
     `/sys/kernel/tracing/enabled_functions` と `available_filter_functions` の確認に移る
3. `[kp] kprobe targets` は 0 のままでよい（前回のゼロ化が同一 boot 内で永続）。
   端末を再起動した場合は 3 に戻るはず

## 2026-11-29 【確定】EPERM の正体は MODULE_STATE_COMING notifier の NOTIFY_BAD

### 確定した事実（実機ログ）
```
lr35: (load_module+0x2598 <- module_enable_text_rox) rv=0
lg39: (blocking_notifier_call_chain_robust+0x0/0x164)
lr39: (load_module+0x295c <- blocking_notifier_call_chain_robust) rv=32770
lr19: (invoke_syscall+0x58 <- __arm64_sys_finit_module) rv=-1
```
- `rv=32770` = `0x8002` = **`NOTIFY_STOP_MASK(0x8000) | NOTIFY_BAD(0x0002)`**
- `notifier_to_errno(0x8002)`: `ret &= ~NOTIFY_STOP_MASK` → 2、`2 > NOTIFY_OK(1)` なので
  `NOTIFY_OK - ret` = `1 - 2` = **-1 = -EPERM**
- printk を伴わない silent EPERM という観測と完全一致。**原因確定**

**呼び出し位置**: `load_module+0x295c` = `prepare_coming_module()`（inline）内の
`blocking_notifier_call_chain_robust(&module_notify_list, MODULE_STATE_COMING, MODULE_STATE_GOING, mod)`

**以前の記録は誤りだった**: plant_core.inc:6412 の「`module_notify_list.head` が 0 =
チェーンは空だから notifier は EPERM の原因ではない」は、head オフセットの読み違い。
チェーンは空ではなく、vendor の notifier が NOTIFY_BAD を返している。

**窓内の他の関数は全て正常（確認済み）**
- `module_finalize` rv=0 (+0x2398)、`strndup_user` rv=0xffffff808b0d3580（有効ポインタ、+0x2454）
- `init_build_id` / `module_bug_finalize` 発火
- `module_enable_rodata_ro` rv=0 (+0x2580)、`module_enable_text_rox` rv=0 (+0x2598)
- `klp_module_coming` / `ftrace_module_enable` は発火せず（inline かスキップ）

**p:/r: 分離の修正も確認**: arm ログが `add=.. errno=.. ret=.. errno=..` の2系統で出ている

### 既存コードの状況（確認済み）
- `notifier_head_off()`（plant_core.inc:2999）と `leak_hook_targets()` 内のチェーン走査
  （3197-3223）は **`#if defined(HOOKS_GATE)` の内側**で、K61821X ではコンパイルされない
- HOOKS_GATE 版の手口: `call == trace_module_notify` のノードを見つけ、
  **そのノードの `next` をゼロ化**してチェーンを切る（vendor が trace_module_notify の
  後ろに居る前提のデバイス依存の実装）
- `NB_CALL_OFF 0x0` / `NB_NEXT_OFF 0x8`（2945-2946）
- 親の書き込みは**ゼロ書きのみ**（`stage_write(addr, 0, ...)`）なので、
  任意ポインタ書き込みでノードを splice out することはできない

### 次にやること（対処方針）
K61821X の DIRECT_FINIT_MODULE 経路に notifier 無効化を追加する:
1. 子側に `dkt_find_notifier(rep)` を新規追加（DIRECT_FINIT_MODULE ブロック内）
   - `dkt_ksym("module_notify_list")` で VA 解決（kallsyms は読める。[kp2] で名前解決済み）
   - head オフセットは `0x38 / 0x40 / 0x48` を試し、全ノードが
     カーネル空間ポインタで `call` がテキスト範囲に入る候補を採用
     （`trace_module_notify` に依存しない判定にする）
   - **チェーン全ノードを `[nb] node=.. call=.. ` でログ出力**。
     core text 判定は `call - g_child_slide - 0xffffffc080000000 < 0x4000000`
     → 外れていれば vendor モジュールのハンドラ
2. ゼロ化対象の決定（ゼロ書きしかできない制約下）
   - vendor ノードが**末尾**なら、その**直前のノードの `next`** をゼロ化 → vendor だけ外れる（外科的）
   - 特定できなければ `module_notify_list + head_off`（head そのもの）をゼロ化 → チェーン全体が空。
     `blocking_notifier_call_chain_robust` は NOTIFY_DONE(0) を返し `notifier_to_errno(0)=0`
   - いずれも `rep->targets[]` に積めば、既存の親側ループが `stage_write` でゼロ化する
     （タイミングも既存どおり: 子の第1報告 → 親がゼロ化 → ack → 子が finit）
3. 期待ログ: `lr39 ... rv=0` または lg39 自体が発火しない → `direct finit_module=0`

### 別件（要確認・今回の blocker ではない）
同じ shark-run.log 内で KO が2種類使われている
- 旧: `stripped=113 kept=210` / `bound=227 live=227` / `newlen=680360`
- 新: `stripped=125 kept=246` / `bound=225 live=225` / `newlen=570296`（= notes 冒頭に記録した
  371 エントリ・CB 125 個の KO と一致）
→ 実行回によって抽出される KSU KO が違う。ロード成功後に取り違えがないか確認が必要

## 2026-11-29 MODULE_STATE_COMING notifier の無効化を DIRECT_FINIT_MODULE に実装

### 変更したファイルと理由

**`exploit/src/plant_core.inc`**（3箇所。すべて DIRECT_FINIT_MODULE 経路）

1. `dkt_core_text()` を新規追加
   - `a >= 0xffffffc080000000 + g_child_slide && a - base < 0x4000000` でカーネルイメージ内判定
   - 理由: ftrace / tracepoint / kprobes の notifier はカーネル本体、vendor のものは
     ロード済みモジュール内にあるので、ハンドラのアドレスで区別できる
2. `dkt_find_notifier(rep)` を新規追加
   - `dkt_ksym("module_notify_list")` で VA を解決
   - head オフセットを `0x40 / 0x38 / 0x48` の順に試す。採用条件を厳しくして誤検出を防ぐ:
     - ノードが 8 バイト整列
     - `notifier_call`（+0x0）がカーネル空間かつ **4 バイト整列**（関数ポインタ）
     - 32 ステップ以内に `next == 0` で**終端すること**
     → rw_semaphore の count / owner は この条件を通らない
   - チェーン全ノードを `[nb] i node=.. call=.. core|MODULE` でログ出力
   - ゼロ書きしかできない制約下での切り方:
     - 最初の **MODULE** ハンドラを見つけ、その**直前ノードの `next`** をゼロ化
     - vendor が先頭なら head 自体をゼロ化
     - MODULE ハンドラが無ければ head をゼロ化（チェーン全体を空に）
   - 対象は `rep->targets[]` に積むので、既存の親側ループが `stage_write` でゼロ化する
     （タイミングは既存どおり: 子の第1報告 → 親がゼロ化 → ack → 子が finit）
   - `g_mstage_disarm` とは無関係に常に実行（これは診断ではなく本命の対処）
3. 子の呼び出しに `dkt_find_notifier(&rep);` を追加（`dkt_find_kprobe(&rep);` の直後）
4. 親のログ文言を `[hd] zero kprobe pre=%#llx` → `[hd] zero slot=%#llx` に変更
   - targets[] に kprobe の pre_handler と notifier のリンクが混在するようになったため

`NB_CALL_OFF` / `NB_NEXT_OFF` と `notifier_head_off()` は HOOKS_GATE 専用ブロック内なので
流用せず、`dkt_find_notifier` 内のローカル定数と独自の判定で実装した（HOOKS_GATE 版は
`trace_module_notify` の位置に依存するデバイス依存実装のため）。

動いている経路（cred chain / kprobe disarm / gate 除去 / KO バインド / 親の保持）は未変更。

### ビルド（確認済み）
- cargo build 成功。バイナリに `module_notify_list` / `[nb] mnl=%#llx head_off` /
  `queue %s slot` / `[hd] zero slot` あり、`PROFILE_61269` なし
- APK SHA-256: `FF4CB27986E1F6A284EA417F286F3BD1817C76B5D3BEFA4B27B7F8E83CB39B10`

### 状況
- `adb install -r` が `INSTALL_FAILED_ABORTED: User rejected permissions` で2回失敗
  （端末側の確認ダイアログ待ち）→ 未インストール

### 次回ログの判定基準
抽出: `^\[nb\]|zero slot|^\[lgT\].*lg39|^\[lgT\].*lr39|direct finit_module|\[load\] mod=`
1. `[nb] mnl=.. head_off=0x..  nodes=N` — head_off が -1 なら3候補すべて外れ。
   その場合は `struct rw_semaphore` のレイアウトを boot.img から求める必要がある
2. `[nb] i node=.. call=.. MODULE` が出るか → vendor notifier の特定
3. `[nb] vendor at i ..; queue prev->next slot=0x..` → `[hd] zero slot=0x..` が対応して出ること
4. **`lr39 ... rv=0`**（または lg39 自体が発火しない）→ notifier 無効化成功
5. `[load] direct finit_module=0` → KO ロード成功。続けて `[load] mod=1` と
   `/sys/module/kernelsu` を確認
- 追記: ダイアログ許可後に `adb install -r` 成功。lastUpdateTime=2026-11-29 19:18:09
  （APK `FF4CB27986E1F6A284EA417F286F3BD1817C76B5D3BEFA4B27B7F8E83CB39B10`）

## 2026-11-29 module_notify_list を kallsyms ではなくプロファイルから渡す

### 分かったこと（確認済み）
- 前回の実行は `[nb] module_notify_list unresolved (0)` で notifier 走査がスキップされた
  - `dkt_ksym("module_notify_list")` が 0 を返す
  - 原因: hooks_defend が **`kallsyms_open` に kprobe を張っている**（前回の [kp2] で確認済み）
    ため、子から見た /proc/kallsyms は全アドレスが 0。`dkt_find_kprobe` が
    `src=static` を優先していたのと同じ理由
- この実行は**端末再起動後**（trace timestamp 77.9s、slide が 0xffffffd9a5.. に変化）
  → `[hd] zero slot=` が3件出ている = kprobe disarm は再実行されている（期待どおり）
- `lr39 rv=32770` は変わらず → notifier が無効化されていないので当然

**静的 VA は README にあった**: `ports/dpd2605/README.md:41`
`module_notify_list 0xffffffc0827986c8`（`modules 0xffffffc0827986b8` の 0x10 先）

### 変更したファイルと理由

**`exploit/src/K61821X_plant.c`**
- profile struct に `module_notify_list` を追加（`load_module_kp` の次、`retry` の前）
- DPD2605 エントリに `0xffffffc0827986c8ULL` を設定
- 他2プロファイルは `0ULL` を1個追加（フィールド数を合わせる）
- `#define MODULE_NOTIFY_LIST_STATIC (g_prof->module_notify_list)` を追加

**`exploit/src/plant_core.inc`**
- `#ifndef MODULE_NOTIFY_LIST_STATIC` → `0ULL` のフォールバックを追加
  （親の受け渡しコードは DIRECT_FINIT_MODULE ガード外にあるため他エンジンでも必要）
- グローバル `g_child_mnl` を追加（slide 加算済みの値を保持）
- 親→子の `ex[7]` を `ex[8]` に拡張し `ex[7] = MODULE_NOTIFY_LIST_STATIC + g_slide`
- 子側の受信も `ex[8]` にして `g_child_mnl = ex[7];`
- `dkt_find_notifier()` の解決順を「パイプ値（static）→ `dkt_ksym()` フォールバック」に変更し、
  ログに `src=static|kallsyms` を出すようにした
- head オフセットが3候補すべて外れた場合に `[nb] probe +0x40 -> ..` のように
  各候補の読み値をダンプする診断を追加（rw_semaphore レイアウト特定用）

動いている経路（cred chain / kprobe disarm / gate 除去 / KO バインド / 親の保持）は未変更。

### ビルドとインストール（確認済み）
- cargo build 成功。バイナリに新ログ書式あり、`PROFILE_61269` なし、
  `0xffffffc0827986c8` のリテラル（C8 86 79 82 C0 ..）が存在することも確認
- APK SHA-256: `2F01B5290D935189135A13BD69B2D20B88912C5121B58EDA31EE25337F8A1FF9`
- `adb install -r` 成功

### 次回ログの判定基準
1. `[nb] mnl=0x... src=static head_off=0x.. nodes=N` — src=static になっていること
2. `head_off=-1` の場合は `[nb] probe +0x40 -> ..` 等3行を見て、
   どのオフセットにカーネルポインタが入っているかで rw_semaphore のサイズを決める
3. `[nb] i node=.. call=.. MODULE` で vendor notifier を特定
4. `[hd] zero slot=` が kprobe 3件 + notifier 1件 = **4件**になること
5. **`lr39 .. rv=0`**（または lg39 未発火）→ `[load] direct finit_module=0`

## 2026-11-29 【大きな前進】notifier 切断で finit_module 成功 → KSU KO がロードされた

### 確認済み（dmesg + /sys/module）

**notifier 切断は効いた。KO は実際にロードされている**
```
[nb] mnl=0xffffffddc0d986c8 src=static head_off=0x40 nodes=14
[nb] vendor at 3 node=0xffffffddc0da4aa0 call=0xffffffddbc28ecd4; queue prev->next slot=0xffffffddc0da5898
[hd] zero slot=... ×4（kprobe 3件 + notifier 1件）
```
dmesg:
```
[56.023089] KernelSU: welcome to KernelSU version 32680, package name me.weishu.kernelsu
[56.023156] KernelSU: sys_call_table=0xffffffddbf9c0d60
[56.023188] KernelSU: patch syscall 18, 0xffffffddbea406c0 -> 0xffffffddc210ff20
[56.023230] KernelSU: dispatcher installed at slot 18
[56.023232] KernelSU: feature: feature management initialized   (sulog/adb_root/selinux_hide/shell_su_adb_only 登録)
[56.023240] KernelSU: initialize_fake_status initialized: sequence=4, policyload=1, enforcing=1
```
`/sys/module/kernelsu` 存在、`/proc/modules`:
`kernelsu 266240 1 - Loading 0xffffffddc210d000 (O+)`
→ **finit_module は通り、module_sig / modversions / alternatives / relocation / notifier の
全ゲートを突破した。syscall dispatcher も設置済み**

**新しい blocker: KSU 自身の init 内で BUG()**
```
[56.138923] Internal error: Oops - BUG: 00000000f2000800 [#1]  SMP
[56.139688] lr : escape_to_root_for_init+0x34/0x58 [kernelsu]
[56.139756] escape_to_root_for_init+0x34/0x58 [kernelsu]
[56.139792] kernelsu_init+0xfc/0x150 [kernelsu]
[56.139831] load_module+0x2af4/0x2d14 (K)
```
- ESR `0xf2000800` = EC 0x3C (BRK) / ISS 0x800 = arm64 の `brk #0x800` = **BUG()/BUG_ON()**
- 発生箇所は `do_init_module`（load_module+0x2af4）→ `kernelsu_init` → `escape_to_root_for_init`
- shark-run.log 側は `[load] direct finit_module=` が出ずに `[fake] child exit status=0xb clean=0`
  → oops が arm64 `die()` → `make_task_dead(SIGSEGV)` で子を殺したため。status 0xb=SIGSEGV の正体

**推定原因（根拠あり）**
`commit_creds()` の `BUG_ON(task->cred != task->real_cred)`。本セッションの chain は
```
[+] stage real_cred target=0xffffff8959f06f80 mode=fake   (task+0x900)
[+] stage fake_cred target=0xffffff8959f06f88 mode=fake   (task+0x908)
```
と**別々の fake plant** を使うため、2つは**別アドレスの fake cred** を指す。
`escape_to_root_for_init` は `prepare_creds()`/`commit_creds()` を呼ぶので BUG_ON が成立する。

### 次にやること（対処案）

**案A（本命）: finit_module を fork した孫プロセスで実行する**
- `copy_creds()` は CLONE_THREAD なしの fork で
  `new = prepare_creds(); p->cred = p->real_cred = get_cred(new);` を行う
  → 親（fake cred, uid0, FULLCAP）の内容をコピーした**正規のカーネル割り当て cred** が作られ、
    **`cred == real_cred` になる**
- つまり fork するだけで「CAP_SYS_MODULE を持ち、かつ cred と real_cred が一致した」タスクが得られる
- そのタスクで finit_module を呼べば `commit_creds` の BUG_ON は成立しない
- vklp の `real_cred != cred` 検出も、そのタスクについては回避できる
- 留意: `prepare_creds` は fake cred の `security` ブロブを kmemdup する。
  現状 `sec=0xffffff8b...f00`（plant ページ内）を指しているので、
  plant ページを release する前に fork する必要がある

**案B（併せて実施したい）: notifier の切り方を最小限にする**
- 現状は node 3 を vendor と判定して `prev->next` をゼロ化したため、
  **node 3〜13 の 11 個**（うち core 7 個）が外れている
- hooks_defend の notifier は node 13（`0xffffffddbbd36c48`）とみられる。
  根拠: 同じ run の kprobe aggr エントリが `0xffffffddbbd36380` / `0xffffffddbbd36308` で
  hooks_defend のデータ領域と一致、`direct_gate_word` の `mod=0xffffffddbbd36fc0` /
  `data=0xffffffddbbd366c8` とも同じ領域
- 選択ロジックを「最初の MODULE ノード」→「hooks_defend のデータ領域に属するノード、
  なければ**最後の** MODULE ノード」に変更し、落とすノード数をログに出す
- KSU は `__jump_table`（0x3d0）と tracepoint を使うので、`jump_label_module_notify` /
  `tracepoint_module_notify` を外したままにするのは危険

### 補足（確認済み）
- `[kp] kprobe targets=3` に戻っている = 端末再起動後なので disarm が再実行された（正常）
- dmesg は spmi/ezm のログで激しく流れるので、oops を取りたければ早めに
  `adb shell dmesg > file` で退避すること

## 2026-11-29 案A（fork した孫で finit）+ 案B（notifier の切断を最小化）を実装

### 変更したファイルと理由

**`exploit/src/plant_core.inc`**（4箇所）

**案B: notifier の切断ノードの選び方**
1. グローバル `g_hd_mod` / `g_hd_data` を追加し、`direct_gate_word()` 内で
   `mod` / `data`（hooks_defend の struct module と .data）を保存
   - 理由: vendor の notifier_block は hooks_defend の .data 内の static 変数なので、
     ノードのアドレスで同定できる
2. `dkt_find_notifier()` のノード選択を変更
   - 旧: **最初**の MODULE ハンドラで切る → node 3 が選ばれ、node 3〜13 の **11 個**
     （うち core 7 個）が外れていた。KSU は `__jump_table`(0x3d0) と tracepoint を使うので
     `jump_label_module_notify` / `tracepoint_module_notify` を落とすのは危険
   - 新: `nodes[i]` が `[g_hd_data, g_hd_data + 0x10000)` に入るノードを最優先、
     無ければ**最後**の MODULE ハンドラ（= 落とすノード数が最小）
   - ログに `hooks_defend` マークと `drops=N`（切り落とす個数）を追加

**案A: finit_module を fork した孫プロセスで呼ぶ**
3. DIRECT_FINIT_MODULE ブロックの finit 呼び出しを fork + pipe 構成に変更
   - 背景: この子タスクは planted fake cred 上で動いており、`task->cred` と
     `task->real_cred` が**別々の plant 由来で別アドレス**。KO の
     `kernelsu_init` → `escape_to_root_for_init` → `commit_creds()` が
     `BUG_ON(task->cred != task->real_cred)` を踏み、
     `Internal error: Oops - BUG: 00000000f2000800` でこのタスクが SIGSEGV で死んでいた
     （= `[fake] child exit status=0xb` の正体。結果ログも残らなかった）
   - `copy_creds()` は非 CLONE_THREAD の fork で
     `p->cred = p->real_cred = get_cred(prepare_creds())` を行うため、
     孫は uid 0 + FULLCAP を**1つの正規 cred** で持ち、2つのポインタが一致する
   - plant ページは保持したままなので `prepare_creds()` が fake cred の
     security ブロブを kmemdup できる
   - 孫が `finit_module` を呼び、`{rc, errno}` を pipe で親に返す。親は `waitpid` して
     `[load] finit fork pid=N status=0xX report=M` をログ
   - pipe / fork が失敗した場合は従来どおり自分で呼ぶフォールバックを残した
   - 副効果: 万一また oops しても死ぬのは孫なので、`[lg] finit=` と
     `[load] direct finit_module=` のログが残る

動いている経路（cred chain / kprobe disarm / gate 除去 / KO バインド / 親の保持）は未変更。

### ビルドとインストール（確認済み）
- cargo build 成功。バイナリに `hooks_defend` / `drops=%d` /
  `finit fork pid=%d status` / `finit fork skipped` あり、`PROFILE_61269` なし
- APK SHA-256: `3634CE9825531BD63C3BE92ECAD6D8910A40ED88D5D2957D709EA98240AD6C28`
- `adb install -r` 成功

### 次回ログの判定基準
抽出: `^\[nb\]|zero slot|finit fork|direct finit_module|\[load\] mod=|^\[lg\] finit=`
1. `[nb] i node=.. call=.. MODULE hooks_defend` が出るか
   → 出れば同定成功。`drops=1`（または小さい値）になっていること
2. `[load] finit fork pid=N status=0x0 report=8` → 孫が正常終了。
   `status=0xb` なら孫も BUG を踏んでいる（cred 以外の原因）
3. **`[load] direct finit_module=0 errno=0`** → ロード成功
4. `[load] mod=1` と `/sys/module/kernelsu/initstate` が `live` になること
   （前回は `coming` で止まっていた）
5. dmesg に `escape_to_root_for_init` の Oops が**出ないこと**

### 実機確認コマンド
```powershell
adb -s 403G9M037U692Y0 shell 'cat /sys/module/kernelsu/initstate; grep -a kernelsu /proc/modules'
```

## 2026-11-29 【達成】KSU KO が Live でロードされた（案A+Bの実機検証）

### 確認済み（実機）
```
kernelsu 184320 1 - Live 0xffffffd98b17a000 (O)
```
- **`Live`**（前回は `coming` で do_init_module 中に oops していた）
  → `escape_to_root_for_init` の BUG_ON を踏まずに `kernelsu_init` が完走した
  → **案A（fork した孫で finit）が効いた**
- base `0xffffffd98b17a000` は今回の boot の slide と整合。再起動後の新規ロード
- `/sys/module/kernelsu/initstate` は No such file → KSU 自身の module hiding が効いている
  （`/proc/modules` には出るので矛盾ではない）

**案B も成功**
```
[nb] mnl=0xffffffd98f1986c8 src=static head_off=0x40 nodes=14
[nb] 13 node=0xffffffd987745c48 call=0xffffffd987784ad0 MODULE hooks_defend
[nb] vendor at 13 ...; queue prev->next slot=0xffffffd9887dd098 drops=1
[hd] zero slot=... ×4（kprobe 3 + notifier 1）
```
- hooks_defend のデータ領域判定でノード 13 を正しく同定。**drops=1**
  （前回は drops=11 で core notifier 7 個を落としていた）
- MODULE ノードは 3 / 11 / 12 / 13 の4個あるが、落としたのは 13 のみ

### 残課題1: finit 以降のログが消える（確認済み）
- shark-run.log は `[load] kern module_layout crc=...` の次が親の
  `[fake] selinux re-zero after gate load (try 2..4)` で終わり、
  `[load] finit fork` / `[lg] finit=` / `[load] direct finit_module=` が**一切出ない**
- それでも KO は Live → 孫の finit は成功している。つまり**ログだけが失われている**
- 原因（推定）: KSU の init が `initialize_fake_status ... enforcing=1` で SELinux を
  再武装するため、以後 child の `open("/data/local/tmp/shark-run.log", O_APPEND)` が
  denied になり logf が黙って失敗する。現在 `getenforce` = **Enforcing**、
  `/proc/sys/kernel/dmesg_restrict` も Permission denied、dmesg も空
- 対処案: finit の結果（rc/errno）を**既存の st_fd パイプで親に送り、親にログさせる**
  （open 不要なので SELinux の再武装に影響されない）。`child_report` /
  `CHILD_EXIT_MAGIC` の仕組みが既にある

### 残課題2: ユーザ空間側（su が使えるようにする）
- `/sdcard/shark-late-load.log` の末尾は
  `[load] cmd forked pid=N` / `[load] wait pid=N live=0` / `[load] waitpid ret=0` の繰り返し
  → ksud のコマンド実行ループが成立していない
- `t61269-hold` の holder プロセスも既に存在しない（ps で見つからない）
- `su` / `/debug_ramdisk` なし、`/data/adb/ksud` は shell では Permission denied

### 次にやること
1. finit 結果を st_fd 経由で親に報告してログを残す（残課題1）
2. その上で ksud の install / manager ハンドシェイクを追い、`su` が生えるまで通す（残課題2）
3. dmesg が読めないので、KSU 側のログは KSU が Live になる前に退避するか、
   親が kmsg を読む既存の in-process スキャンを finit 直後に回す

### 補足
- dmesg は KSU ロード後に読めなくなるので、oops の有無を見たい場合は
  実行直後ではなく**別 boot で**、あるいは KSU ロード前に退避する必要がある
- APK は `3634CE9825531BD63C3BE92ECAD6D8910A40ED88D5D2957D709EA98240AD6C28`

## 2026-11-29 finit 結果を報告パイプ経由で親にログさせる

### 変更したファイルと理由

**`exploit/src/plant_core.inc`**（3箇所）

1. `CHILD_LOAD_MAGIC 0x4c4f4144`（"LOAD"）を `CHILD_EXIT_MAGIC` の隣に追加
   - 既存の `struct child_exit`（24B）をそのまま使い、magic だけ変えて別種のレコードにする
   - 理由: KO が live になると KSU の init が
     `initialize_fake_status .. enforcing=1` で SELinux を再武装するため、
     以後 child の `logf()` はログファイルを open できず**全部無音になる**。
     実際 KO が Live になった run では `[load] direct finit_module=` が1行も出なかった。
     報告パイプ（fd 4）は既に開いている fd なので SELinux 再武装の影響を受けない
2. 子: DIRECT_FINIT_MODULE の finit 直後、`diag_read()` より**前**に
   `{magic=CHILD_LOAD_MAGIC, safe=drc, reason=derr, usage=kl}` を
   `syscall(SYS_write, 4, ..)` で送る
   - フィールドの使い回し: `safe`=finit の戻り値、`reason`=errno、`usage`=KO 長
3. 親: `wait_child_clean()` のレコード解析に `CHILD_LOAD_MAGIC` 分岐を追加し
   `[fake] child load finit=%d errno=%d len=%llu` を出力
   - 固定長リーダなので、load レコード → exit レコードの順に自然に処理される

動いている経路（cred chain / kprobe disarm / notifier 切断 / fork finit / 親の保持）は未変更。

### ビルド（確認済み）
- cargo build 成功。バイナリに `child load finit=%d errno=%d len=%llu` あり、
  `PROFILE_61269` なし
- APK SHA-256: `E1F5203168080FFCF72EBA2A778B98FE6DEB9877F873091041932021DAFFAA8F`

### 状況
- `adb install -r` が `INSTALL_FAILED_ABORTED: User rejected permissions` で失敗（ダイアログ待ち）

### 次回ログの判定基準
- **`[fake] child load finit=0 errno=0 len=570296`** が出れば finit 成功が記録として残る
  （これまでは KO が Live でもログが無かった）
- `finit=-1 errno=1` なら EPERM 再発。`finit=-1 errno=17`(EEXIST) なら
  前回の KO が残っている → 再起動が必要
- 併せて `[load] finit fork pid=N status=0x0` も見る（親のログではなく子のログなので、
  SELinux 再武装前に書けていれば出る）
- 実機: `grep -a kernelsu /proc/modules` が `Live` であること

### 次の課題（未着手）
ユーザ空間側: `/sdcard/shark-late-load.log` が
`cmd forked pid=N` / `wait pid=N live=0` の繰り返しで ksud のコマンド実行が成立していない。
`su` が生えるまで ksud install / manager ハンドシェイクを追う必要がある

## 2026-11-29 報告パイプ修正の検証 → 成功。ただし bind_symbols の非決定性で今回は KO 未ロード

### 確認済み（実機、ボタン実行 実行）

**報告パイプ修正（残課題1）は成功 — これが今回の目的で、達成**
```
[load] finit fork pid=12416 status=0 report=8
[load] direct finit_module=-1 errno=2
[fake] child load finit=-1 errno=2 len=375736
```
- `status=0` = fork した孫がクリーン終了（前回の BUG/SIGSEGV なし → 案A も健在）
- SELinux 再武装後も finit 結果がログに残った（これまでは無音だった）
- `[km] kernelsu: Unresolved symbol kallsyms_lookup_name (err -2)` 等、
  カーネルの kmsg も in-process スキャンで拾えている

**今回ロードできなかった真因: bind_symbols の非決定性**
```
[+] stage kptr_restrict ... mode=zero attempt=1
[load] kptr_restrict=2 modules_disabled=0      ← 子が読むと依然 2
[load] bound=0 live=0 missing=225
[load] direct finit_module=-1 errno=2 (ENOENT)
```
- `bind_symbols`（t66127_binder.inc:676）は未定義シンボルを
  `live_kallsyms_addr()`（同:91）で `/proc/kallsyms` から解決する
- hooks_defend が kallsyms の show_value を false にする（内部 kra=2 を追跡、
  実カーネル変数のゼロ化を無視）ため、全アドレスが 0 → 225 個すべて miss
- 未解決シンボルのまま KO が渡り、カーネルの simplify_symbols が
  unknown symbol で **ENOENT(-2)** を返す（errno=2 の正体）
- GATE_SYM_COUNT=0（t61821x_syms.h は空）なので静的フォールバックが無い

**非決定性の根拠**
- 前回 Live になった run は `bound=225 live=225 missing=0` で、
  `[load] live commit_creds=0x..` 等 225 行が出ていた = その run は kallsyms が読めた
- 今回は読めなかった。kptr_restrict の実効値（hooks_defend の kra）が run ごとに揺れる

### 対処案（2択）
A. **そのまま再実行**: 非決定的なので、kallsyms が読める run を引けば
   bound=225 → フルロード → Live になる（前回実証済み）。手軽だが不安定
B. **kallsyms_open kprobe も disarm して決定化**（本命）:
   [kp2] の全 kprobe ダンプに `kallsyms_open+0 pre=0x..57..（hooks_defend）` があるので、
   load_module kprobe と同じ要領で kallsyms_open の pre_handler を dkt で特定・ゼロ化する。
   そうすれば show_value が実 kptr_restrict（親がゼロ化済み）に従い、/proc/kallsyms が
   実アドレスを返す → bind_symbols が毎回成功する
   - 実装: dkt_find_kprobe を汎用化して kallsyms_open の静的 VA（boot.img から）も
     プロファイルに追加し、そのバケットを歩いて pre_handler を rep.targets に積む

### 補足
- getenforce=Permissive（plant ヒット）。cred chain は毎回成功している
- APK は `E1F5203168080FFCF72EBA2A778B98FE6DEB9877F873091041932021DAFFAA8F`

## 2026-11-29 案B 実装: kallsyms_open kprobe を disarm して bind を決定化

### 変更したファイルと理由

**`exploit/src/K61821X_plant.c`**
- profile struct に `kallsyms_open` を追加（module_notify_list の次）
- DPD2605 に `0xffffffc08058cb08ULL` を設定（[kp2] の runtime 0xffffffd65b58cb08 から
  slide 0x15db000000 を引いて逆算。load_module kp のチェックが完全一致で検算済み）
- 他2プロファイルに `0ULL` を1個追加、`#define KALLSYMS_OPEN_STATIC` を追加

**`exploit/src/plant_core.inc`**
- `#ifndef KALLSYMS_OPEN_STATIC` → `0ULL` フォールバック
- グローバル `g_child_ksopen` を追加
- 親→子の ex[8]→ex[9] に拡張、`ex[8] = KALLSYMS_OPEN_STATIC + g_slide`
- 子側の ex[8]→ex[9]、`g_child_ksopen = ex[8]`
- `dkt_find_kprobe()` の `[kp2]` 全バケットダンプの直後に kallsyms_open disarm を追加:
  `kaddr[i] == g_child_ksopen` のノードを見つけ、`knode[i] + 0x40`（pre_handler）を
  rep->targets に積む。kallsyms_open は単一 kprobe で pre が直接 vendor ハンドラ
  （[kp2] で pre=0x..571cf014 = hooks_defend text）なので、+0x40 を1つゼロ化で足りる
  - 静的 VA でマッチ（kallsyms 自体がこの write まで読めないので名前照合は使えない）

### 順序（確認済み・既存機構に乗る）
子の第1レポートで dkt_find_kprobe が kallsyms_open slot を targets に積む →
親が全 targets をゼロ化（[hd] zero slot） → ack → 子が bind_symbols で /proc/kallsyms を読む。
load_module disarm と同じタイミングなので、bind より前に確実に landed する。

### ビルドとインストール（確認済み）
- cargo build 成功。バイナリに `KALLSYMS disarm @` とVAリテラル `0xffffffc08058cb08` あり、
  `PROFILE_61269` なし
- APK SHA-256: `BD7076A7D5E4033D6A1EF376B5F021D5255247BF3792C73A534AC361EF21617A`
- `adb install -r` 成功

### 次回ログの判定基準
1. `[kp2] KALLSYMS disarm @0x..58cb08 node=0x.. pre=0x..` が出る（found）
2. `[hd] zero slot=` が **5件**（load_module 3 + notifier 1 + kallsyms 1 ※mstage 分で増える場合あり）
3. **`[load] bound=225 live=225 missing=0`**（これまで missing=225 だったのが解消）
4. `[load] live commit_creds=0x..` 等の解決ログが並ぶ
5. `[fake] child load finit=0 errno=0` → `grep -a kernelsu /proc/modules` が `Live`
6. 失敗パターン: `kallsyms_open kprobe not found` → 静的 VA か slide 誤り（別 boot で VA 再確認）

## 2026-11-29 【マイルストーン達成】kallsyms_open disarm で KO が決定的に Live

### 確認済み（実機・ボタン実行 1発）
```
[kp2] KALLSYMS disarm @0xffffffe122b8cb08 node=0xffffffe11d980650 pre=0xffffffe11d975014
[hd] zero slot=... ×5   (load_module 3 + notifier 1 + kallsyms 1)
[load] bound=225 live=225 missing=0 slide=0x20a2600000   ← 毎回成功するようになった
[load] bound=570296 missing=0
```
実機:
```
kernelsu 184320 2 - Live 0xffffffe1212d8000 (O)
```
- **refcount=2 + Live** = KernelSU manager（me.weishu.kernelsu、インストール済み確認）が
  syscall dispatcher（slot 18）経由で kernel module と通信している
- 案B（kallsyms_open の kprobe disarm）で bind_symbols の非決定性が解消。
  これまで run 依存だった missing=225 が確実に missing=0 になった
- kernel 側のエクスプロイトチェーンは**全段突破**:
  cred → selinux/各種フラグ → kprobe disarm → notifier 切断 → fork で finit →
  bind 決定化 → KO Live

### 残課題2のみ: ユーザ空間の ksud デーモン / su
- `/data/adb/ksud` と `/data/adb/ksu/bin/` は存在（shell からは Permission denied = root 所有）
  → manager が成果物を配置済み
- ただし **ksud プロセスが常駐していない**（ps に無し）
- `/sdcard/shark-late-load.log`: `cmd forked pid=N` → `wait pid=N live=0` の繰り返し
  = late-load が ksud を起動しようとするが常駐しない
- `su` バイナリはまだどこにも無い
- → 次はこの ksud デーモンを正しい uid/SELinux コンテキストで常駐させ、
  `su` を生やす作業（kernel 側とは別レイヤ）

### ログの注意（残課題1の続き）
- 今回も `[fake] child load finit=` / `[load] finit fork` が shark-run.log に出ていない
  （KO Live 後の SELinux 再武装でパイプ報告が親に届く前に切れている可能性）
- ただし KO が Live なので finit は成功している。ログ経路は後で詰める（本質問題ではない）

### APK
`BD7076A7D5E4033D6A1EF376B5F021D5255247BF3792C73A534AC361EF21617A`

## 2026-11-29 ★PoC 目標達成★ KernelSU manager が「動作中 [Jailbreak mode] / LKM」

### 確定（KernelSU manager アプリの画面で確認）
- **動作中 [Jailbreak mode]**（緑チェック）
- バージョン: 32680-5 カスタム / **LKM** / アプリ v3.3.1 (32680-5)
- カーネル: 6.18.21-android17-5-gcea11336439a-abogki554936751-4k（= dpd2605 ターゲット）
- Device model: iQOO Pad Ultra / Fingerprint: vivo/DPD2605/...

→ AGENTS.md の目的「dpd2605（6.18.21 vendor）で KernelSU の LKM（KSU KO）を
  読み込めるようにする」を**達成**。vivo への PoC 報告が可能な状態。

### 最終的に効いた決定打の連鎖（全て本セッションで確定）
1. g_prof NULL deref 修正（子に kprobe VA をパイプで渡す）→ FAIL=cred 解消
2. load_module kprobe の pre_handler を disarm（g_mstage_disarm=1）→ load_module 突入
3. MODULE_STATE_COMING notifier を切断（hooks_defend ノードのみ、drops=1）→ finit の EPERM 解消
4. finit を fork した孫で実行 → commit_creds の BUG_ON(cred!=real_cred) 回避 → KO が Live
5. kallsyms_open kprobe を disarm → bind_symbols が毎回成功（missing=0）→ 決定的に Live

### 残（任意・PoC には不要）
- adb shell から `su` を叩く導線（ksud デーモン常駐 / su バイナリ）は未整備だが、
  KernelSU manager 経由の Superuser 付与は動作している（refcount=2）。
  PoC（KO ロード）としては完了

### 成果 APK
`BD7076A7D5E4033D6A1EF376B5F021D5255247BF3792C73A534AC361EF21617A`

## 2026-11-29 su 導線: ksud ライフサイクル + adb_root/su_compat 有効化を exploit に統合

### 現状調査（確認済み・実機）
- KernelSU manager の libksud.so（`.../me.weishu.kernelsu-.../lib/arm64/libksud.so`）は
  shell から exec 可能。`libksud.so --help` でサブコマンド確認:
  module/post-fs-data/services/boot-completed/late-load/insmod/install/unload/
  uninstall/sepolicy/profile/feature/debug/kernel/...
- `ksud debug su`（Root Shell）は uid 2000(shell) からは
  `ksuctl failed: Operation not permitted (os error 1)` → shell は未許可
- `ksud feature list` に adb_root(ID=3)/su_compat(ID=0)/shell_su_adb_only(ID=6) 等。
  dmesg で KO が各ハンドラ登録済みを確認済み。`feature set <ID> <0|1>` は root 必須
- `ksud boot-info current-kmi` = android17-6.18（kernel interface は生きている）
- su バイナリは未配置、/system/bin/su は inaccessible

### 変更したファイルと理由
**`exploit/src/plant_core.inc`**（DIRECT_FINIT_MODULE の finit 後、`ksud install` の直後）
- root ワーカー（uid 0、ksuctl 受理される）で以下を run_cmd_bounded 実行:
  1. `ksud post-fs-data` / `ksud boot-completed`（ライフサイクルを完了させ su 環境を整える）
  2. `ksud feature set adb_root 1`（adbd を root 化 → `adb root` で root shell）
  3. `ksud feature set su_compat 1`（従来の `su` コマンドを有効化）
  4. `ksud feature set shell_su_adb_only 0`（adb 由来 shell でも su 可に緩める）
- 各結果を `KSUD_STAGE`/`KSUD_FEATURE` として stdout と shark-late-load.log に出力
- adbd 再起動は exploit 内で行わない（ライブ adb 接続を切らないため）。
  ユーザーが `adb root` で拾う設計
- `MANAGER_INSTALL_RC` も file_log に残すよう追加

動いている経路（KO ロードまで）は未変更。失敗しても KO ロードは巻き戻らない best-effort。

### ビルドとインストール（確認済み）
- cargo build 成功。バイナリに `KSUD_STAGE`/`KSUD_FEATURE`/`post-fs-data`/`boot-completed` あり
- APK SHA-256: `DC4151C9479E86B24B08131FB55DF34D0C82D0CD2739DE81C249690517D5AC5A`
- `adb install -r` 成功

### 次回の検証手順
1. ボタン実行 実行
2. `/sdcard/shark-late-load.log` で `KSUD_STAGE post-fs-data rc=0` /
   `KSUD_FEATURE adb_root=1 rc=0` 等を確認
3. `adb root` → `adb shell id` が uid=0 になるか
4. ならなければ `ksud debug su` を shell から再試行（su_compat/allowlist 側の確認）

## 2026-11-29 su 導線: finit 直後に前倒し + suu 配置（worker 死の回避）

### 前回の失敗分析（確認済み・shark-late-load.log）
- `MANAGER_INSTALL_RC=0` の直後が `[load] worker exit=0` で、KSUD_STAGE/FEATURE が1行も無い
- = install の後、私の su ブロックに到達する前に worker が死んでいた run がある
- 原因: KO が Live 化 → init が SELinux enforcing 再武装 + vendor モジュールが
  fake-cred worker を reap。install に到達するのも不定（過去 run で MANAGER_INSTALL は
  出たり出なかったり）。dmesg ダンプ（system() 複数回）で時間を食う間に殺される
- `adb root` は `adbd cannot run as root in production builds`、`id`=shell のまま
  （adb_root feature が有効化されていない＝そもそも set されていなかった）

### ユーザー提供の重要情報
vivo 他機種では **su コマンドがカーネルで名前ブロックされ、`suu` にリネームしたら動いた**。
→ KernelSU の su 導線でも「su」という名前の exec が vendor にブロックされる可能性。

### 変更したファイル（exploit/src/plant_core.inc）
1. `ksu_bringup(ksud)` ヘルパーを新設。install → post-fs-data → boot-completed →
   feature set（adb_root=1 / su_compat=1 / shell_su_adb_only=0）→ `/dev/suu` に ksud をコピー
   （/dev は tmpfs で shell から exec 可。su という名前を避ける）
2. 呼び出しを **finit 成功直後**（`[load] direct finit_module=0` の直後、遅い dmesg ダンプより前）
   に移動。worker が最も生きていて SELinux を permissive に保てるうちに走らせる
3. 後段（install 後）の旧 su ブロックと旧 install は撤去（early 実行に一本化）

### ビルドとインストール（確認済み）
- バイナリに `KSUD_INSTALL`/`KSUD_FEATURE`/`KSUD_SUU`/`/dev/suu` あり、`PROFILE_61269` なし
- APK SHA-256: `8E16A4AFA040E85346F1FF9CEF77DF184F173BA346F2F312AB5930E9CC1D603A`
- install 成功

### 次回の検証
1. ボタン実行
2. `grep -aE "KSUD_INSTALL|KSUD_STAGE|KSUD_FEATURE|KSUD_SUU" /sdcard/shark-late-load.log`
   → `KSUD_FEATURE adb_root=1 rc=0` 等が出るか（出れば early 実行成功）
3. `adb root` → `adb shell id` が uid=0 か（adb_root 効いたか）
4. だめなら `/dev/suu su`（名前ブロック回避版の root shell）を試す
5. feature set が rc≠0 なら、uid0-worker でも ksuctl が通らない可能性 →
   manager 経由での feature set（manager は認可済み）を検討

## 2026-11-29 su 導線 v2: ksu_bringup を fork 孫（生存プロセス）で実行

### 前回 v1 の失敗（確認済み）
- finit 直後に worker 側で ksu_bringup を呼んだが、KSUD 行も /dev/suu も出ず
- 原因: worker は **fake cred** プロセスなので、KO が live 化すると vendor/KSU の
  tamper チェックが即 reap。finit 成功直後でも worker 側コードは走りきれない

### 決定的な気づき
finit を呼んでいる **fork 孫**は、plain fork の copy_creds で
`cred == real_cred`（uid 0, FULLCAP）の**正規タスク**になっている。
= fake cred 検出に引っかからず reap されない。だから孫は生き残る。

### 変更（exploit/src/plant_core.inc）
- ksu_bringup の呼び出しを worker から **fork 孫の中**（finit 成功 rr[0]==0 の直後、
  pipe で結果を親に返した後、_exit 前）に移動
- worker がその後 reap されても、孫は init に再 parent されて ksu_bringup を完走する
- worker 側の呼び出しは削除

### ビルドとインストール
- APK SHA-256: `D61FC0AF17EF927E353F824251695B6FFEDCAF3A2792A2250F8C1C671E3BFA8B`
- install 成功

### 次回検証
1. ボタン実行
2. `grep -aE "KSUD_INSTALL|KSUD_STAGE|KSUD_FEATURE|KSUD_SUU" /sdcard/shark-late-load.log`
   → 今度は孫が生きているので出るはず。特に `KSUD_FEATURE adb_root=1 rc=0`
3. `ls -l /dev/suu`、`adb root` → `id`、だめなら `/dev/suu su`
4. feature set が rc≠0（ksuctl Operation not permitted）なら、uid0 でも不足で
   manager 認可が要る → manager 経由 feature 設定へ切替

## 2026-11-29 ★su 導線 完成★ ksud debug su で root shell、/dev/suu ラッパー化

### 達成（実機確認）
- 孫（cred==real_cred の生存プロセス）で ksu_bringup が完走:
  ```
  KSUD_INSTALL rc=0
  KSUD_STAGE post-fs-data rc=0
  KSUD_STAGE boot-completed rc=0
  KSUD_FEATURE adb_root=1 rc=0
  KSUD_FEATURE su_compat=1 rc=0
  KSUD_FEATURE shell_su_adb_only=0 rc=0
  KSUD_SUU rc=0
  ```
- `ksud feature get` で adb_root Value:1 / su_compat Value:1 を確認（孫の set が効いた）
- **`libksud.so debug su` で adb shell が root 化**:
  `uid=0(root) ... context=u:r:ksu:s0`、shell 不可の `/data/adb`（ksu, ksud）を列挙できた
- `/dev/suu`（`exec <ksud> debug su` のラッパー、755）作成 →
  `echo id | /dev/suu` で root。vivo の「su」名前ブロックを回避（ユーザー情報どおり）

### su の使い方（この boot 中）
```
# ワンコマンド（コマンドを渡す）
echo 'ls /data/adb' | adb shell /dev/suu
# 対話
adb shell /dev/suu
# ラッパー無しでも
echo 'id' | adb shell '<ksud path> debug su'
```
※ `adb root` は production build のため不可（`adbd cannot run as root`）。
  adb_root=1 でも adbd 自身の起動チェックが拒否。root は ksud debug su / /dev/suu 経由で取る。

### 補足（確認済み）
- feature set は uid0 の孫から ksuctl が通った（KSU は uid==0 を許可する実装）。
  manager 経由は不要だった
- /dev は tmpfs なので /dev/suu は reboot で消える。ボタン実行 実行時に毎回再作成される
- KO 抽出の非決定性（680360/570296/375736 variant）で missing=225→ENOEXEC になる run があり、
  Live になるまで ボタン実行 を数回要する場合がある（kptr_restrict ゼロ書きの landing 依存）

### 変更（exploit/src/plant_core.inc）
- `ksu_bringup()` を新設、fork 孫（reap されない）から実行
- install → post-fs-data → boot-completed → feature set(adb_root/su_compat/shell_su_adb_only)
  → /dev/suu ラッパー作成
- KSUD_SUU を ksud コピーからラッパースクリプト（`exec <ksud> debug su`）に変更

### 最終 APK
`216CB153BDF0FC58E1ADA2510D427FC85722C606F6676542A768C77C819E19FE`

## 2026-11-29 トラブルシュート: 黒画面 / manager 遅い・Superuser 出ない

### 黒画面（ソフトリブート後）
- 原因確定: `ksud soft-reboot` が surfaceflinger/zygote/system_server を stop したが、
  実行時注入 LKM には init 連携が無く、userspace を復帰させる post-fs-data→boot→services の
  再実行経路が存在しない。`sys.boot_completed=0`、各 init.svc=stopped のまま固着
- 対処: 実機リブート（LKM は非永続なのでクリーン起動）。**soft-reboot は使用禁止**

### manager 遅い / Superuser 画面出ない（再起動+Shark 再実行後も）
- システムは健全（確認済み）: ランチャーは滑らか、MemAvailable 11GB、
  /proc/pressure cpu/io ≈0、holder（libk61821x.so t61269-hold, pid）は
  rt_sigsuspend で S(sleeping) = 正常 park
- 重いのは **me.weishu.kernelsu アプリ単体**（前景時 290-344% CPU）:
  - logcat: `Choreographer: Skipped 456 frames`, `Davey! duration=2786ms`,
    `dequeueBuffer 2.78s`, `ITransactionComposerListener took 2777ms`
    = メインスレッドが Superuser アプリ一覧の構築で詰まり描画が数秒/frame
  - vivo の vart ART hardening が全操作にオーバーヘッド → 多数アプリのリスト構築が激重
  - 背景に回すと CPU 消滅（プロセス終了）= 前景 UI バウンド、システム全体の問題ではない
- インストール済み KSU manager は me.weishu.kernelsu の1つのみ（ksud debug package も一致）
- この run は su bring-up が未完（ksuctl Operation not permitted / /dev/suu なし）=
  KO ロード同様の非決定性。manager↔kernel が degraded だと manager が retry して悪化し得る

### 結論と推奨
- 黒画面は soft-reboot 起因。実機リブートで回復。soft-reboot 禁止
- manager の重さは主に KernelSU manager アプリ側（vivo vart + 多数アプリの Superuser 一覧）。
  root 自体は manager UI 無しで `ksud debug su` / `/dev/suu` で取れる
- bring-up が完走した run（= su が通る run）では manager も「動作中」表示で操作できていた。
  未完の run では degraded。ボタン実行 は su が通るまで数回要する（非決定性）
- 改善余地: bring-up を軽く（boot-completed / su_compat を外し、adb route / ksud debug su のみ）
  して manager への負荷/干渉を減らす案。要検証

## 2026-11-29 bring-up 軽量化 + モジュール動作の整理

### 変更（exploit/src/plant_core.inc ksu_bringup）
- デフォルトで `boot-completed` を**実行しない**（post-fs-data のみ）
  - 理由: boot-completed は manager の full module + app-profile 再スキャンを発火させ、
    vivo vart + 多数アプリで me.weishu.kernelsu が ~300% CPU・Superuser 使用不可になる
  - `PYB110_KSU_FULL` 環境変数をセットした時だけ boot-completed も実行（従来挙動）
- post-fs-data は残す（KSU のモジュールマウントに必要）
- feature set / suu はそのまま
- APK SHA-256: `6B3DC520508916E7BF8660AE490281E0EDB012FD23CE15D888A51E20641FF402`

### モジュール動作とソフトリブートの関係（整理・一部推測）
- KSU モジュールは post-fs-data でマウントされる（これは bring-up で実行済み）
- **ただし実行時注入 LKM の制約**: post-fs-data を boot 後に走らせても、
  マウントは「それ以降に起動するプロセス」にしか効かない。既に動いているアプリは
  別の mount namespace を持つため反映されない
  - → モジュールを既存アプリに効かせるには userspace（zygote/アプリ）の再起動が要る
  - KSU の soft-reboot はそれ（userspace 再起動）を狙うが、本構成では init 連携が無く
    surfaceflinger/zygote が復帰せず黒画面になる
- 「ソフトリブートできないとモジュールが動かない」= 半分正しい:
  - モジュール自体のマウントは post-fs-data で可能
  - 既存アプリに反映させる再起動の手段が無い（soft-reboot が壊れる）のが問題
- 対策候補（未実装・次段）:
  1. 安全な userspace 再起動を bring-up に追加: `setprop ctl.restart zygote`
     （surfaceflinger は止めず zygote だけ再起動 → アプリが再起動してマウントを継承）。
     KSU のモジュールマウントがカーネル側で global namespace に効いていれば反映されるはず
  2. 永続化（boot/init_boot パッチ）に移行 → runtime 注入の制約自体を回避（別アプローチ）

### 次回検証
1. ボタン実行（軽量版）→ su 通るか + manager が軽くなったか
2. `grep KSUD_STAGE /sdcard/shark-late-load.log` に post-fs-data のみ（boot-completed 無し）
3. manager の Superuser が開けるか（CPU が張り付かないか）

## 2026-11-29 軽量化は無効 → manager の重さはアプリ側確定 / zygote 再起動でモジュール反映

### 軽量化の結果
- boot-completed を外しても manager は軽くならなかった（ユーザー報告）
- → manager の重さは **KernelSU manager アプリ自体**（vivo vart + Superuser 一覧構築）で、
  exploit 側からは解消不可。root は manager UI 無しで ksud debug su / /dev/suu から取る運用

### 変更（exploit/src/plant_core.inc ksu_bringup 末尾）
- モジュールが有効な場合のみ `setprop ctl.restart zygote` を実行（KSUD_ZYGOTE ログ）
  - 判定: `/data/adb/modules/*/` に module.prop があり disable/remove が無いものが1つでもあれば en=1
  - ctl.restart zygote = init の正規 userspace 再起動（surfaceflinger は止めない）
    → zygote→system_server→全アプリが再起動し、post-fs-data のモジュールマウントを継承
  - ksud soft-reboot と違い init 連携済みの経路なので黒画面にならない
  - bring-up の最後に実行（この孫=zygote 子孫は巻き込まれて死ぬが問題なし。
    holder は init の子なので生存し timer node を保持＝リブート不変条件は維持）
  - モジュール無しなら NO_MODULES でスキップ（全アプリkill を避ける）
- APK SHA-256: `ACCF9369AEF31F292350F0F027E751BB56A8BF54E39A626E191361A3DB03D114`

### 検証手順
1. KernelSU manager でモジュールを1つインストール（まだ反映されない状態）
2. ボタン実行 実行 → post-fs-data がマウント → モジュール有りなので zygote 再起動
3. 全アプリ再起動後、モジュールが効いているか確認
4. `grep KSUD_ZYGOTE /sdcard/shark-late-load.log` で RESTARTED / NO_MODULES を確認
5. 黒画面にならず通常起動に戻ること（surfaceflinger 維持）

### 注意
- zygote 再起動は実質「アプリ全再起動」。Shark アプリ自身も再起動される
- KSU のモジュールマウントがカーネル側で global namespace に効いていない実装なら
  zygote 再起動でも反映されない可能性 → その場合は永続化（boot パッチ）が必要

## 2026-11-29 pd2454-kernelsu-runner の参照評価（モジュール問題に対して）

### pd2454 runner の正体（確認済み・ソース読解）
- Vivo X200 Ultra (PD2454, 6.6.127 android15) 用の temporary-root bootstrap
- **ストック manager の KO ではなく、専用ビルドの KernelSU** を使う:
  `CONFIG_KSU_SELF_RESOLVED_DATA=y CONFIG_KSU_NO_TEXT_POKE=y`（self-data / no-text-poke branch）
  → KO が自前で private data と credentials を解決。**manager userspace の
    install / post-fs-data / feature set が一切不要**（README 明記: "No Manager library
    replacement, UID socket bridge, data facts file, generic module fallback or
    SELinux-hide feature"）
- su は insmod 時のモジュールパラメータ **`allow_shell=1`** で有効化
  （`insmodf kernelsu-p.ko 0 allow_shell=1`）。我々の ksud feature set 後処理が不要
- `ksrename.h` で module image を別名化（kernelsu→vfcs_sec, ksu_→vvs_, ksud→kdmd）= 隠蔽
- hooks_defend 無力化は我々と**完全一致**（8個の pre_handler ゼロ化、flag語ゼロ化、
  notifier の **unlink**、heap kprobe sweep）。notifier は nulling でなく unlink（null は panic）
  も一致。→ 我々のアプローチの正しさを裏付け

### モジュール（installable module system）への参考度
- **直接は参考にならない**: この runner は KSU の**モジュールシステムを扱っていない**。
  "no generic module fallback" と明記。扱う .ko は KSU root KO 本体のみ、reboot まで pin
- つまり「KSU モジュールが効かない」問題そのものの解決例ではない

### 最大の示唆（アーキテクチャ転換）
現状の「ストック manager 埋め込み KO + userspace bring-up」ではなく、
**専用ビルドの self-data KSU KO + allow_shell** に切り替えると:
- manager 不要 → **manager の重さ問題が消える**（根本回避）
- su がモジュールパラメータでクリーン（feature set 不要）
- ただし KSU モジュールの mount namespace 問題（既存アプリ反映）は依然残り、
  zygote 再起動 or 永続化（boot パッチ）が別途必要

### dpd2605 へ適用する場合の作業
- self-data/no-text-poke ブランチの KernelSU を dpd2605 の KMI（android17-6.18）向けに
  ビルドし、unbound kernelsu.ko を得る（ストック manager の KO は使わない）
- 我々の K61821X ローダはそのまま流用可（guard 無力化は一致）。allow_shell パラメータ対応と
  self-data を前提に bring-up を簡素化（install/feature set を削除）
- モジュール反映は現状の ctl.restart zygote か永続化で対応

### 結論
- su / ロード / guard 無力化の参考としては**非常に有用**（かつ我々の実装を裏付け）
- installable module を効かせる直接解はこの runner には無い。モジュールは
  mount namespace の制約が本質で、runtime 注入では zygote 再起動か永続化が必要

## 2026-11-29 self-data / allow_shell 切り替えの検討（lkm 基盤あり）

### 重要発見
- **`allow_shell=1` はストック KO でも使える**: lkm/README.md:81「官方/Next/BakaSU 全てが
  このパラメータを定義」。= 今載せている official KSU KO に finit の params で `allow_shell=1`
  を渡せば、ksud feature set の後処理なしで shell su が有効になる見込み
- **lkm/ に 6.18.21 向けビルド基盤が既存**（プリビルド .ko は無し、DDK docker でビルド）:
  - build-kernelsu.sh（官方 382KB）/ build-next.sh / build-bakasu.sh / build-sukisu.sh /
    build-finasu.sh
  - **build-hybridmount.sh = Hybrid Mount VFS provider**（モジュールマウントの provider。
    「モジュールが効かない」問題の本命の鍵）
  - build-susfs.sh = SUSFS guard（隠蔽）
  - ビルド要件: Docker + DDK image(ghcr.io/ylarod/ddk-min:android17-6.18) + GKI 6.18.21 源 + KDIR
  - 注意: KDIR を明示（-e KDIR=/work/kdir/android17-6.18）しないと vermagic が 6.18.32 になる。
    vermagic だけ変えて別 minor の官方 ko 流用は ABI/CFI 不一致でクラッシュ
- 我々のデバイスは `gcea11336439a`、lkm README は `gf957accaf563`。同 6.18.21 だが別ビルド。
  我々のローダは vermagic/modversions を patch するので load 自体は可能な見込み（要検証）

### 切り替え計画（段階）
**Step 0（即・低コスト）**: finit params を "" → "allow_shell=1" に変更（ストック KO のまま）。
  - [plant_core.inc] の finit_module 呼び出し4箇所の params を allow_shell=1 に
  - 効けば ksud feature set / install bring-up を削除でき、su が manager 非依存に
    → manager の重さは su に無関係になる
  - 効果検証: ボタン実行 後に素の adb shell から su 相当が通るか

**Step 1（中）**: lkm/build-kernelsu.sh（or next）で 6.18.21 KO をビルド、ストック manager 抽出をやめる
  - Docker/DDK 環境が要る（Windows なら Docker Desktop + GKI 源 + KDIR マウント）
  - K61821X ローダはそのまま流用（guard 無力化は pd2454 と一致で実証済み）

**Step 2（モジュール本命）**: build-hybridmount.sh で Hybrid Mount provider をビルドしてロード
  - これが KSU モジュールの mount を担う。runtime 注入でのモジュール反映の正攻法
  - 併せて susfs guard で隠蔽

### 推奨
- まず Step 0（allow_shell=1）を試すのが最小コストで方向性を検証できる
- モジュールを本当に効かせるのは Step 2（Hybrid Mount）が本線。ただし Docker ビルド環境が前提

## 2026-11-29 Step0 実装: finit params に allow_shell=1

### 変更（exploit/src/plant_core.inc）
- finit_module の params を "" → "allow_shell=1" に（DIRECT/fork/フォールバック 4箇所）
- init_module フォールバックの params も "allow_shell=1" に
- 公式 KSU がこのパラメータを定義（lkm/README.md:81）。shell(uid 2000) に自動で root 付与される想定
  → 成功すれば ksud の install/feature set bring-up 無しで su が通り、su が manager 非依存になる
- APK SHA-256: `1A61284ECA1F5E3ABCB8D2B2C3713BBB7DD49FBEFE2058DCE31B1C30518F9483`

### 検証（ボタン実行 後）
1. `grep -a kernelsu /proc/modules` が Live（allow_shell param で finit が失敗しないこと）
   - もし ENOENT/EINVAL なら、このストック KO が allow_shell を未定義 → 別 KO が要る
2. KSUD bring-up を介さずに shell から root が取れるか:
   - `ksud debug su` が Operation not permitted を返さず root shell になるか
   - できれば bring-up の feature set が未完の run でも su が通れば allow_shell 独立を確認

## 2026-11-29 Step0 検証: allow_shell=1 成功 / 黒画面=manager フリーズ

### 結果（実機確認）
- **allow_shell=1 で su 成立**: `echo id | ksud debug su` → `uid=0(root) context=u:r:ksu:s0`
  - bring-up の feature set に依存せず、カーネルレベルで shell(uid2000) に root 付与
  - = su が **manager 非依存**になった（Step0 の狙い達成）
- kernelsu Live（allow_shell param で finit は失敗しない＝公式 KO が対応）
- **黒画面の正体 = KernelSU manager アプリの前景フリーズ**（210% CPU, UI スタール）。
  `am force-stop me.weishu.kernelsu` で**即ホーム復帰**。システム/カーネル障害ではない
  - boot_completed=1、surfaceflinger/zygote/system_server/systemui すべて稼働
  - 我々の ctl.restart zygote は**未発火**（NO_MODULES。モジュール無し）→ 黒画面は我々起因でない
- /dev/suu は今回欠落（KSUD_SUU rc=0 は出ていた）。孫の mount ns かリブートで消えた可能性だが、
  `ksud debug su` 直接で root が取れるので実害なし

### 示唆（次の簡素化）
allow_shell で su が通るので、ksu_bringup の **install / feature set は不要**にできる。
これらが manager を起動/同期させてフリーズ（黒画面）を誘発している疑いが強い。
→ bring-up を「post-fs-data（モジュール用）+ suu + (モジュール時)zygote」だけに削り、
  install/feature set を外せば manager を触らずに済み、黒画面回避 + 高速化が見込める。
  su は allow_shell が担う。manager は libksud.so/KO 供給のため「インストール済み」であればよく、
  起動・同期は不要。

## 2026-11-29 ksu_bringup 軽量化（install/feature set 削除）

### 変更（exploit/src/plant_core.inc）
- allow_shell=1 で su が通るので、ksu_bringup から **install / feature set を削除**
  - 既定は: モジュール有効時のみ post-fs-data（KSUD_PFD ログ）→ suu 作成 →
    モジュール時 zygote 再起動。install/feature set なし = manager を一切起動しない
    → 黒画面（manager フリーズ）回避 + 高速化
  - PYB110_KSU_FULL で従来の install + boot-completed + feature set を復活可
- su は finit の allow_shell=1 が担当（kernel-level 付与）、`ksud debug su` / /dev/suu で取得
- APK SHA-256: `E10C7345591014C211302A11C31AD00A99CB3903D6C0EB46FA0112C0F240C359`
  （ビルド成功確認、KSUD_PFD/allow_shell 文字列あり）

### 状況
- dpd2605（403G9M037U692Y0）が adb から切断。別端末 CPH2765(OnePlus) が接続中。
  インストール未完了 → dpd2605 再接続後に `adb -s 403G9M037U692Y0 install -r` が必要
- 追記: dpd2605 再接続後に軽量版 APK (E10C7345) を install 成功。

## 2026-11-29 bind リトライ改修（missing=225 の非決定性対策）

### 原因整理（確認済み）
- missing=225 は hooks_defend が /proc/kallsyms をゼロで返すため bind_symbols が
  225 シンボル全部未解決 → カーネルの simplify_symbols が ENOENT。KO ロード失敗
- kallsyms が読める条件: kallsyms_open kprobe が disarm 済み **かつ** kptr_restrict=0。
  さらに hooks_defend は /proc/kallsyms を open する度に kptr_restrict を re-pin する
  （FINDINGS: modules_open/kallsyms_open の pre_handler が毎 open で saved>kptr なら戻す）
- 親の disarm 書き込みが遅れて landing する/ re-pin が競合する run で初回読みが全ゼロ → missing=225

### 変更（exploit/src/plant_core.inc、DIRECT と HOOKS_GATE 両方の bind ブロック）
- bind_symbols を**最大6回リトライ**（missing=0 になるまで）
  - bind_symbols は SHN_UNDEF のみ触るので再実行は累積的（解決済みは SHN_ABS でスキップ）
  - 各リトライ前に **kptr_restrict=0 を再書き込み**（re-pin 対策）＋ 250ms 待機（disarm 定着待ち）
- **missing>0 のまま終わったら finit をスキップ**（壊れた KO を ENOENT で載せない）
  → その run は失敗扱いになり、再タップでフレッシュな plant/disarm を引ける
  - 従来は missing=225 でも okb=1 → finit → ENOEXEC/ENOENT と無駄な load を試みていた
- ログ: `[load] bind retry N: missing=M` / `bind unresolved missing=M; skip finit`
- APK SHA-256: `5AF4188ED5D1CA94B0446864C78525B06C6CECD22FD440C07471150763704EDC`

### 期待
- disarm が遅延 landing/transient なだけの run はリトライで missing=0 に回復 → ロード成功率↑
- disarm が完全に landing しない run は skip finit で早期に失敗 → 再タップで次の plant

## 2026-11-29 bind リトライ検証 + zygote 再起動が自動リブートを誘発 → 既定オフ

### bind リトライ
- この run は bind 初回成功（missing=0）で retry 未発火。KO は Live になった（slide 0x131cc）
  → リトライ自体の効果検証は次回 missing>0 を引いた時だが、少なくとも回帰なし

### 重大: ctl.restart zygote が system_server を壊し自動リブート（確認済み）
- ロード後に `system_server DOWN` / `package` サービス消失 / `/sdcard` FUSE
  "Transport endpoint is not connected" → 数分で端末が**自動リブート**（watchdog）
- soft-reboot と同じく、**この実行時 LKM では userspace 再起動（zygote も）が復帰しない**
- → **runtime LKM 注入ではモジュールの既存アプリ反映は本質的に不可能**。
  userspace 再起動が必須だがそれが必ず壊れる。モジュールは永続化（boot パッチ）でしか効かない

### 変更（exploit/src/plant_core.inc）
- ctl.restart zygote を**既定で実行しない**（`PYB110_KSU_RESTART` で明示的 opt-in の時のみ）
  - 既定: `KSUD_ZYGOTE skipped (unsafe on runtime LKM...)` とログのみ
- APK SHA-256: `7D61A418F42E96EF2DB36D8A514AF2EF6C297BD88AC9242F96AC6C09610ED7D3`

### 現状の確定結論
- **su/root**: allow_shell=1 で `ksud debug su` / /dev/suu から取得可能（manager 非依存）
- **ロード信頼性**: bind リトライ + missing>0 で finit skip により改善方向。非決定性は残る
- **モジュール**: runtime LKM では反映不可（userspace 再起動が壊れる）。
  効かせるには lkm/ の永続化系（Hybrid Mount + boot パッチ/永続 KSU）が必要
- **manager**: アプリ側が重い。su は manager 不要なので触らない運用

## 2026-11-29 モジュール反映の回避策: Hybrid Mount（VFS 再配置）で可能

### Hybrid Mount の仕組み（lkm/hybridmount 読解）
- NoMount 由来の **VFS パス再配置カーネルサブシステム**。mount namespace ベースではない
- 実ディレクトリの inode の **lookup/iterate 操作をフック**して、仮想ファイル/ディレクトリを注入
  （HM_FLAG_VIRTUAL_DIR / WHITEOUT / OPAQUE）
- inode レベルのフックなので **全プロセスにグローバルに効く**（mount namespace 非依存）
  → **既に動いているアプリにも userspace 再起動なしで反映される**
  = zygote 再起動 / soft-reboot の破壊問題を回避できる本命
- UID フィルタ（uid add/del）+ ルール（rule add/del）。CLI は `hybrid-mount vfs ...`
- 変更は非永続（per-boot）。runtime LKM 注入と相性が良い

### 回答: root / lkm ビルドで回避できるか → YES（Hybrid Mount 経由）
- **root 単体**: nsenter で特定アプリの namespace に個別 mount は可能だが、
  全既存アプリへのグローバル反映は userspace 再起動なしでは不可（限定的）
- **lkm ビルド（Hybrid Mount）**: VFS inode フックでグローバル反映 → **userspace 再起動不要**。
  これがモジュール反映の正攻法。必要作業:
  1. `lkm/build-hybridmount.sh` を Docker/DDK で 6.18.21 向けにビルド → hybridmount.ko
  2. K61821X ローダで KSU KO と一緒に 2本目の LKM として load（guard 無力化は流用）
  3. allow_shell で得た root から `hybrid-mount vfs rule/uid add` でモジュール内容を注入
     （/data/adb/modules の system/ → rule にマッピングする統合が別途必要）
- 併せて SUSFS guard で隠蔽、`/sys/module/hybridmount` で provider 確認（vfs-doctor）

### 位置づけ
- su/root: 完了（allow_shell）
- モジュール反映: runtime LKM の素の mount では不可 → **Hybrid Mount で回避可能**（要ビルド）
- 永続化（boot パッチ）に行かなくても、Hybrid Mount を runtime で load すれば
  モジュールを効かせられる見込み

## 2026-11-29 Hybrid Mount ビルド: 環境調査

### 現状（確認済み）
- Windows: Docker なし / WSL2 Ubuntu あり（停止中）
- WSL Ubuntu: docker なし / DDK image なし / GKI源・KDIR なし / clang なし / 既ビルド .ko なし
- lkm/hybridmount: プリビルド .ko なし（ソースのみ）
- build-hybridmount.sh は `make -C $KDIR M=$HM ... modules`（DDK コンテナ内、KDIR マウント前提）

### ビルドに必要なもの
1. Linux + Docker（WSL に導入 or 別ホスト）
2. DDK image `ghcr.io/ylarod/ddk-min:android17-6.18-20260828`（~GB pull）
3. GKI 6.18.21 源（android17-6.18-2026-06_r9）+ KDIR（gki_defconfig + modules_prepare +
   security/selinux/built-in.a）。※DDK 内蔵 KDIR は 6.18.32 なので要 6.18.21 override
4. `bash lkm/build-hybridmount.sh` → hybridmount-6.18.21.ko

### 判断待ち
- WSL に一式セットアップ（Docker 導入 + image pull + GKI 源取得 + KDIR 準備）するか、
  ユーザーの別ビルドホストを使うか

## 2026-11-29 Hybrid Mount ビルド環境: Docker 疎通 → DDK pull 中

### 進捗
- Docker Desktop の WSL 統合を有効化（GUI トグル）→ WSL Ubuntu で `docker` 動作確認
  （/usr/bin/docker, Server Version 29.9.3）
  - 注: settings-store.json の直接編集は版依存で失敗。GUI の Resources→WSL Integration が確実
  - WSL の binfmt WSLInterop は無効だったが、Docker Desktop 統合は socket 注入なので無関係
- repo は WSL から /mnt/c/Users/hosig/Documents/git/Shark-Moto で参照可
- **DDK image `ghcr.io/ylarod/ddk-min:android17-6.18-20260828` を pull 中**（background task brvhzyqeb）

### pull 完了後の手順
1. まず DDK 内蔵 KDIR（6.18.32）でビルド試行（軽い案）:
   ```
   REPO=/mnt/c/Users/hosig/Documents/git/Shark-Moto
   docker run --rm \
     -v $REPO/lkm/hybridmount:/work/hybridmount \
     -v $REPO/lkm/build-hybridmount.sh:/work/build-hybridmount.sh:ro \
     -v $REPO/lkm/out:/out \
     -e KDIR=/opt/ddk/kdir/android17-6.18 \
     ghcr.io/ylarod/ddk-min:android17-6.18-20260828 \
     bash /work/build-hybridmount.sh
   ```
   → out/hybridmount-6.18.21.ko（実際は 6.18.32 vermagic。ローダで patch 前提）
2. K61821X ローダに2本目 LKM ロード経路を追加（KSU KO と同じ bind/guard-disarm/finit）、
   allow_shell root から `hybrid-mount vfs rule/uid add` でモジュール注入
3. ABI/CFI 不一致で load/動作に問題が出たら、GKI 6.18.21 源を取得して KDIR を modules_prepare
   （厳密案）に切替

### 注意
- 6.18.32 KDIR 産物は vermagic/ABI が device(6.18.21,gcea11336439a)と差がある。
  ローダの modversions patch で load までは通る見込みだが、VFS フックは kernel 構造体
  オフセット依存なので ABI 差が致命的になり得る → その場合は厳密案が必須

## 2026-11-29 ★Hybrid Mount KO ビルド成功★（DDK 内蔵 6.18.32 KDIR）

### 成果
- `lkm/out/hybridmount-builtin-6.18.32.ko`（400,864 B）
- DDK 正規 clang: r584948c clang 22.0.1、BTF 付き、正常ビルド（CC→MODPOST→LD→BTF）
- vermagic: `6.18.32-4k-g47cc22554442-dirty SMP preempt mod_unload modversions aarch64`
  - device は 6.18.21。GKI KMI は android17-6.18 内で ABI 安定の想定 → 構造体互換の見込み
  - ロードは K61821X ローダの replace_vermagic + fix_modversions patch 前提（ストック KSU と同手口）

### Docker 環境メモ（再現用）
- Docker Desktop WSL 統合を有効化（GUI トグル）
- `~/.docker/config.json` の `credsStore: "desktop.exe"` を削除（WSL interop 無効で
  docker-credential-desktop.exe が exec できず pull/run 失敗していた）
- DDK image 12.8GB。ビルドは `lkm/wsl-build-hm.sh`（/tmp/hm にコピーして make modules）

### 次の大仕事: K61821X ローダに2本目 LKM ロードを統合
1. hybridmount.ko を device に stage（adb push or app 同梱）
2. KSU ロード成功後の孫コンテキスト（guards disarm 済み・同 boot）で、
   同じ bind_symbols/strip/replace_vermagic/fix_modversions/finit を hybridmount.ko にも適用
   - hooks_defend の notifier/kprobe は同 boot 中 disarm 継続中なので2本目も通るはず
   - hybridmount は allowlist 非対象だが notifier unlink 済みなら NOTIFY_BAD は発火しない
3. load 後 `/sys/module/hybridmount` 確認、allow_shell root から `hybrid-mount vfs doctor`
4. モジュール（/data/adb/modules/*/system）→ `hybrid-mount vfs rule add` のマッピング

### リスク
- 6.18.32 産物が 6.18.21 で VFS フック時にクラッシュしたら厳密案（GKI 6.18.21 源で再ビルド）

## 2026-11-29 段階1: hybridmount 最小 load テスト経路を実装（検証待ち）

### 変更（exploit/src/plant_core.inc）
- `load_extra_ko(path, slide)` 新設: `/data/local/tmp/hybridmount.ko` があれば
  KSU KO と同じ patch 列（bind_symbols[リトライ付] → fix_adrp_range → strip_cb_alternatives →
  null_elf_sections → replace_vermagic → strip_module_sig → fix_modversions → write → finit）
  を適用。params は ""（hybridmount は KSU ではない）
  - 結果を file_log `[hm] finit=.. errno=.. mod=..` と stdout `HM_FINIT=..` に出力
  - `/sys/module/hybridmount` の有無で load 確認
- 呼び出し: 生存する孫（cred==real_cred）で KSU finit 成功後、ksu_bringup の直前
  - 同 boot 中 guards（notifier unlink / load_module kprobe）disarm 継続 → 2本目も通る想定
- ファイル非存在なら skip（opt-in）

### ビルド
- APK SHA-256: `DBB35B6D1F267CA16067B790B5EC6C76CBFD7B8A93B12BC5C54A4B4348B11B33`
- hybridmount KO: `lkm/out/hybridmount-builtin-6.18.32.ko`（device の /data/local/tmp/hybridmount.ko へ push 予定）

### 検証手順（端末再接続後）
1. `adb install -r` + `adb push hybridmount-builtin-6.18.32.ko /data/local/tmp/hybridmount.ko`
2. ボタン実行（KSU Live になる run を引く）
3. `/sdcard/shark-late-load.log` の `[hm] finit=.. errno=.. mod=..` を確認
   - finit=0 mod=1 → 6.18.32 KO が 6.18.21 で load 成功＝ABI 互換 → 次へ（rule マッピング）
   - finit=-1 errno=8(ENOEXEC)/22 → modversions/ABI 不一致 → 厳密案（GKI 6.18.21 源で再ビルド）
   - リブート/クラッシュ → VFS フックの構造体 ABI 不一致 → 厳密案

## 2026-11-29 ★段階1 成功★ hybridmount(6.18.32) が 6.18.21 で load

### 実機結果（確認済み）
```
[hm] load /data/local/tmp/hybridmount.ko
[hm] bound len=445760 missing=0
[hm] finit=0 errno=0 mod=1
hybridmount 53248 0 - Live 0xffffffdf5d4b2000 (O)
kernelsu  184320 1 - Live 0xffffffdf5d3eb000 (O)
/sys/module/hybridmount 存在
```
- system health: boot_completed=1 / system_server UP / pm OK / リブート無し
- → **DDK 内蔵 6.18.32 KDIR 産物が 6.18.21(gcea11336439a) で load・init 成功**。
  GKI KMI 安定でロード互換が成立。ローダの bind/vermagic/modversions patch で 2本目 LKM も通った
- 同 boot 中に guards(notifier/kprobe) disarm 継続 → 2本目の finit も NOTIFY_BAD で弾かれず通過

### 未検証（次段で確認）
- VFS フック（inode lookup/iterate）はルール未設定で未発火 → 構造体オフセット ABI の最深検証は残る
  （load+init 成功は強い互換証拠だが、フック動作で確定する）

### 段階2（モジュール反映）に必要なもの
- **hybrid-mount CLI**（Hybrid-Mount/meta-hybrid_mount の userspace ツール）が必要。
  lkm/hybridmount はカーネルモジュール源のみで CLI は未取得。keyring 経由で rule/uid を登録する
  - `hybrid-mount vfs doctor` で provider 応答確認、`rule add`/`uid add` で注入
- モジュール（/data/adb/modules/*/system の上書き）→ rule へのマッピング実装
- CLI は allow_shell root から実行

### 変更（コミット対象）
- exploit/src/plant_core.inc: load_extra_ko 追加 + 孫から呼び出し
- APK: `DBB35B6D1F267CA16067B790B5EC6C76CBFD7B8A93B12BC5C54A4B4348B11B33`
- lkm/out/hybridmount-builtin-6.18.32.ko、lkm/wsl-build-hm.sh、lkm/wsl-fix-docker-creds.sh

## 2026-11-29 VFS Support を正規統合（hybridmount を libhybridmount.so として）

### 判明: 「VFS Support」は hybridmount の統合ポイント（ただし exploit 側が未実装だった）
- アプリ: `vfsSupport` チェック → `PYB110_VFS=1` / `PYB110_VFS_KO=$nativeDir/libhybridmount.so`
  （JailbreakCore.kt:248,275,282 / MainActivity / AutoJailbreakService / AppStrings "VFS Support"）
- exploit: `PYB110_VFS` は**どこでも getenv されていなかった**（UI/env 配線のみのスタブ）
  - 参考: SUSFS も DIRECT 経路では add_kh_entry の hash whitelist のみ（HOOKS_GATE 用）で finit なし

### 変更
- exploit/src/plant_core.inc: load_extra_ko の呼び出しを env 駆動に
  - `PYB110_VFS=1` かつ `PYB110_VFS_KO` があればそのパスを load、無ければ
    /data/local/tmp/hybridmount.ko（手動テスト）にフォールバック
- app/app/src/main/jniLibs/arm64-v8a/**libhybridmount.so** = hybridmount-builtin-6.18.32.ko をコピー
  - install 後 nativeDir/lib/arm64/libhybridmount.so に展開されることを確認（400,864 B）
- APK SHA-256: `90804FC87795CF1200E8FA44C904732608531BA5B266E989DBFCA2E4C6AD5C7B`

### 使い方（ユーザー操作）
1. Shark アプリで **「VFS Support」をオン**
2. ボタン実行（KSU Live になる run を引く）
3. `/sdcard/shark-late-load.log` の `[hm] finit=0 errno=0 mod=1` と `/sys/module/hybridmount`
   → VFS Support 経由で hybridmount がロードされる

### 残: 段階2（モジュール反映）
- hybrid-mount CLI（meta-hybrid_mount の userspace）で `vfs rule/uid add` を叩く統合がまだ。
  それまでは hybridmount は load されるだけで rule 未設定（VFS フックは発火しない）

## 2026-11-29 ★VFS Support 統合 動作確認★（env 経由でロード）
- 再起動 + 「VFS Support」オン + ボタン実行 の結果（実機）:
  ```
  kernelsu    184320 1 - Live 0xffffffe4b7b8c000
  hybridmount  53248 0 - Live 0xffffffe4b7c53000
  [hm] load /data/app/~~.../com.shark.kty-.../lib/arm64/libhybridmount.so   ← env 経由
  [hm] finit=0 errno=0 mod=1
  ```
- = PYB110_VFS=1 → PYB110_VFS_KO(nativeDir/libhybridmount.so) → load_extra_ko が env パスをロード
  → 「VFS Support」チェックが exploit まで通貫。手動 /data/local/tmp ではなく app 同梱 KO を使用
- device 健全、両モジュール Live、リブートはテスト用の手動のみ
- 「hybridmount: inaccessible」はコマンドのクォート誤りで device 無関係

### ここまでの到達点
- KSU LKM ロード（PoC）: 完了
- su/root（allow_shell, ksud debug su, /dev/suu）: 完了
- hybridmount(VFS provider) ロード: 完了（6.18.32 ビルドが 6.18.21 で動作、VFS Support 統合済み）
- 残: 段階2 = hybrid-mount CLI で rule/uid を登録してモジュール内容を実際に注入

## 2026-11-30 段階2: hybridmount 制御プロトコル解析 + hmctl ドライバ作成

### プロトコル（hybridmount.c/.h 読解で確定）
- 制御は keyring key-type "hybridmount" 経由。`add_key("hybridmount", desc, &payload_addr, 8, keyring)`
  - preparse が datalen==8/4 を user addr として読み、`hm_process_payload(addr)` を呼ぶ → 常に -ECANCELED
    を返す（鍵は作らない＝制御チャネル）。実結果は payload->status
- `struct hm_payload{ u64 magic; u32 cmd; u32 target_uid; i32 status; u32 arg1; u32 data_size;
  char buffer[4068]; }` packed = 4096B（**ページ整列必須**。pg_off+sizeof>PAGE_SIZE で -EFAULT）
- magic=0x4859425249444D4F ("HYBRIDMO" BE)。CAP_SYS_ADMIN 必須
- cmd: 1=GET_VERSION,2=ADD_RULE,3=DEL_RULE,4=ADD_UID,5=DEL_UID,6=CLEAR_ALL,7/8=CLEAR_*,9/10=GET_*
- ADD_RULE: buffer = レコード列。各 `hm_rule_hdr{u32 flags;u32 uid;u16 v_len;u16 r_len}`(12B)
  + v_path(v_len) + r_path(r_len)。data_size=総バイト、arg1=開始カーソル(0)
  - v_path=見える仮想パス, r_path=実体(モジュール内ファイル)。flags: IS_DIR=1,VIRTUAL_DIR=2,WHITEOUT=4,OPAQUE=8
- DEL_RULE: `hm_del_hdr{u32 uid;u16 v_len}` + v_path
- ADD_UID: target_uid（そのuidにルール適用）

### 作成: lkm/hmctl.c（CLI 代替の最小ドライバ）
- `hmctl version` (GET_VERSION=doctor), `uid <u>`, `add <v> <r> [dir]`, `del <v>`,
  `module <moddir> <uid>`（moddir/system を再帰 walk して /system/.. に rule 一括登録）
- mmap で 4096B ページ整列 payload、add_key 呼び出し、status 表示
- NDK clang でビルド済み: `lkm/hmctl`（10,968 B、aarch64）

### 検証（端末再接続後、hybridmount Live の状態で）
1. push `/data/local/tmp/hmctl`、chmod 755
2. root（/dev/suu）で `hmctl version` → "hm1" status=0 なら provider 応答（doctor OK）
3. `hmctl add /system/xxx /data/local/tmp/yyy` + 対象 uid → 仮想ファイルが見えるか
   → VFS フックの実動作（構造体 ABI の最深検証）を確定
4. OK なら `hmctl module /data/adb/modules/<id> <uid>` で実モジュール反映

### 状況
- dpd2605 が adb 切断中。再接続 + VFS Support オンで ボタン実行（hybridmount Live）後にテスト

## 2026-11-30 21:50 段階2 検証: hmctl で VFS 注入 実機成功（hybridmount Live）

### 結果（確認済み・実機 dpd2605）
- root 取得: この boot では `/dev/suu` が shell から Permission denied（不可視）。
  `<kernelsu manager>/lib/arm64/libksud.so debug su` 直接で uid=0 ksu:s0 を取得して実施
- `hmctl version` → `version: hm1 status=0`（provider 応答 = doctor OK）
- `hmctl add /system/hmtest.txt /data/local/tmp/yyy`（uid=0）→ status=0
  - root / shell(2000) 双方で ls -l・cat（中身一致）・readdir（`ls /system` に出現）すべて OK
  - dmesg: `Superblock successfully hijacked for dev: 0xfe0000c` / `Successfully added injection rule`
  - `hmctl del` → status=0、即座に No such file（削除も動作）
  - Oops/WARNING なし、kernelsu・hybridmount とも Live のまま
  → **VFS フック（lookup/getattr/read/iterate）の実動作 = 構造体 ABI の最深検証 OK**
- `hmctl module /data/adb/modules/vivo-global-ify 0` → 5 ルール全て status=0
  - 上書き: /system/etc/nr_product_country.xml、/product/etc/sysconfig/cn_feature.xml
    → md5 がモジュール版に一致（root/shell とも）
  - 新規: /product/overlay/{GmsConfigOverlayGeotz,GmsConfigOverlayGSA,treble-overlay-volte-framework}.apk
    → `/system/product/overlay` と `/product/overlay` の両方に出現、apk md5 一致（全読み出し OK）
  - rule は親ディレクトリの実 inode（symlink 解決後）に付く: /system/product/... で登録 → /product/... でも見える
  - 2 つ目の superblock(0xfe0000e = product) も hijack された

### 判明（確認済み・hybridmount.c 読解）
- **ADD_UID は除外リスト**（`hybridmount_is_uid_blocked`）。旧 hmctl `module` は対象 uid を
  ADD_UID してしまい、そのuidからモジュールが見えなくなるバグだった
- rule の target_uid=0 = 全 uid に適用、非0 = その uid のみ

### 変更: lkm/hmctl.c（再ビルド済み 11,744 B）
- `module`: cmd_uid 呼び出しを削除（上記バグ）。uid 引数は rule の target_uid（0=全員）
- `map_dir`: 実 FS に既存のディレクトリ（/system/product symlink 等）には dir rule を張らず再帰のみ
  （全 uid で実ディレクトリを仮想ディレクトリで覆い隠す事故を防止）。中身のない新規ディレクトリ・
  `.placeholder`/`.replace` はスキップ
- `module <moddir> <uid> dry` で適用せず一覧表示
- usage: `uid` = block uid と明記

### 未確認・推測
- 推測: overlay apk / sysconfig xml は system_server の起動時スキャンで読まれるため、boot 後に
  ロードされる hybridmount では「見える」だけで framework への反映は次の起動まで起きない
  （zygote/system_server 再起動は危険なので今回は実施せず）
- ルールはカーネル内のみ。再起動で消える（永続化なし）
- 一般アプリ uid（10xxx）からの見え方は未確認（uid=0 rule なので見える想定）

### 次にやること
- exploit 側: hybridmount ロード直後（post-fs-data 相当、zygote 前）に hmctl module を全有効モジュールへ
  自動適用する統合（APK に hmctl 同梱 → load_extra_ko 後に実行）。そうすれば framework 反映も起きる
- /dev/suu が shell から見えない件（mount ns か SELinux ラベル）の確認

## 2026-11-30 22:00 段階2統合: hybridmount ロード直後に全モジュール自動適用（inline 移植）

### 変更（確認済み・ビルド成功）
- exploit/src/plant_core.inc: lkm/hmctl.c の `module` ロジックを **inline C 移植**
  - 追加関数: hm_add_rule / hm_map_dir / hm_has_content / apply_modules_vfs
    + struct hm_payload / hm_rule_hdr（hmctl.c と同一 ABI）
  - add_key("hybridmount", ...) をプロセス内で直接発行（CAP_SYS_ADMIN は生存孫が保持）
  - apply_modules_vfs: `/data/adb/modules/*/` を走査し、module.prop あり・disable/remove なし・
    system/ ありのモジュールだけを map_dir で rule 登録（uid=0=全員）。hmctl.c と同じ安全策
    （実在ディレクトリは覆わず再帰のみ／空の新規ディレクトリ・markerはスキップ／ADD_UID は呼ばない）
- 呼び出し位置: 生存する孫（cred==real_cred, uid0, FULLCAP）で
  `load_extra_ko(hybridmount)` 直後・`ksu_bringup`（zygote 経路を含む）の**前**に apply_modules_vfs()
  → KO Live かつ zygote 前にルールがカーネルへ入る
- ガード: /sys/module/hybridmount 不在なら no-op、PYB110_VFS_NOAPPLY=1 で明示オプトアウト（手動テスト用）
- バイナリ同梱は不要（inline 化）。既存経路（gate除去/KOバインド/親保持/早期panic解除/direct finit/
  VFS Support env ロード）は不変

### ビルド
- .so 再コンパイル: cargo (k61821x, NDK r29.0.13113456) → libk61821x.so 499288→**502048 B**
  - HM_APPLY / "[hm] applied" / "[hm] module" 文字列を .so 内に確認
- APK: :app:assembleDebug 成功。APK 内 lib/arm64-v8a/libk61821x.so = 502048 B（新版同梱確認）
- APK SHA-256: `B9F4E24756A3DED4FC11B5D21207ACF726A6438F95DF04DCBDB553BCA15C319A`
  （app-debug.apk, 75,768,378 B）

### 期待ログ（実機で VFS Support オン + ボタン実行時）
- `/sdcard/shark-late-load.log` に:
  ```
  [hm] finit=0 errno=0 mod=1
  [hm] module <id>: +N files +M dirs   (有効モジュールごと)
  [hm] applied K modules, F files, D dirs
  ```
- stdout: `HM_APPLY mods=K files=F dirs=D`

### 未確認・次にやること
- 実機検証: iQOO Pad Ultra 接続中。VFS Support オン + ボタン実行で上記ログと、
  一般 uid からモジュールファイルが見えるかを確認（APK 入れ替え + 実行はユーザー確認後）
- framework 反映は依然として次回起動依存の可能性（zygote 再起動は本機で危険なため未実施）

## 2026-11-30 22:14 ★段階2統合 実機 end-to-end 成功★（hybridmount ロード直後に全モジュール自動適用）

### 検証条件（確認済み・実機 dpd2605 / iPA2691 = iQOO Pad Ultra, release 6.18.21 …gcea11336439a…）
- 署名済み release APK を上書きインストール（署名一致でデータ保持）
  - ビルド: `assembleRelease -PsharkVivo=true -PsharkVivo61821=false`（VIVO_IQOO_SUPPORT=true かつ
    runnerLib=libk61821x.so になる唯一の組合せ。device は PD2606 ではないので vivo61821=false で非ブロック）
  - APK 内 libk61821x.so=502048 B（新版）, libk61821p.so 除外
  - **app-release.apk SHA-256: `82D4A7583D04F985661E5BA205C6727AA2BA99F17AC42EF04E4988BC81BE5CC5`**（18,760,831 B）
- vfs_support=true / 有効モジュール vivo-global-ify / manager=me.weishu.kernelsu
- 再起動（前回 run の kernelsu を落としてクリーン化）→ run（VFS Support オン）

### 結果（/sdcard/shark-late-load.log）
```
[hm] finit=0 errno=0 mod=1
[hm] module vivo-global-ify: +5 files +0 dirs
[hm] applied 1 modules, 5 files, 0 dirs
```
- = load_extra_ko(hybridmount) 成功直後、ksu_bringup(zygote 経路) の前に apply_modules_vfs() が
  inline で add_key("hybridmount") を発行し、有効モジュールの rule を全自動登録した
- kernelsu(184320) + hybridmount(53248, Used by 3) とも Live、crash/Oops なし

### ルール実効性（非 root uid 2000 から確認）
- overlay apk 新規注入: GmsConfigOverlayGSA.apk(8542B) / treble-overlay-volte-framework.apk(16734B)
  → `/system/product/overlay` と `/product/overlay` の両方に出現・読める
- 上書き: cn_feature.xml(126B, 両パス md5 一致) / nr_product_country.xml(backing 実体 0B とmd5一致)
- module の system/product は ../product への symlink。backing はそこにあり、
  rule は symlink 解決後の実 inode に付くため /system 側・/product 側の双方で見える（hmctl 手動時と同挙動）

### 確定した到達点
- hybridmount(VFS provider) の自動ロード + **有効モジュールへの rule 自動適用**が exploit に統合され、
  「VFS Support オン + run」だけで hybridmount ロード直後・zygote 前に全モジュールが VFS 注入される
- 手動 hmctl 不要。バイナリ同梱せず inline C 化（CAP_SYS_ADMIN は生存孫が保持）

### 未確認・推測（据え置き）
- 推測: boot 後ロードのため overlay apk/sysconfig の framework 反映は次回起動依存の可能性
  （zygote 再起動は本機で危険なため未実施）。ファイル可視性＝VFS フックの実動作は確認済み
- 永続化なし（再起動でルール消滅、毎回 run で再適用される設計）
