# twdiw-verify

用來驗證數位憑證皮夾（Taiwan Digital Identity Wallet）憑證的 C 函式庫。

**非官方。** 本函式庫與數位發展部無關，也未經其認可。

[English](README.md)

## 目前狀態

開發初期。本函式庫已可離線驗證憑證與憑證出示（presentation）：簽章、有效期間、持有人綁定、Disclosure，
以及出示內容的 audience 與 nonce。另附一個命令列工具，可將檔案中的憑證或憑證出示交給函式庫驗證。

**本函式庫不檢查發行端是否受信任，也不檢查憑證是否已被撤銷或停用。** 這些檢查需要網路連線。驗證成功時會回傳
發行端識別碼與每張憑證的狀態清單項目，由呼叫端自行查驗。詳見[檢查與未檢查的項目](#檢查與未檢查的項目)。

**本函式庫已用數位發展部沙盒發行的一張憑證測試過，但尚未以實際的憑證出示測試過。** 2026 年 12 月 16 日，
命令列工具驗證了一張沙盒憑證的簽章部分：發行端簽章、有效期間與持有人綁定。
憑證出示與 Disclosure 尚未以實際資料測試過。測試中的憑證與憑證出示都是合成資料，依照
[docs/credential-format.md](docs/credential-format.md) 的格式產生，而該文件是閱讀數位發展部的原始碼整理而成。這次測試的經過與重做的方法，請見
[docs/testing-with-the-sandbox.md](docs/testing-with-the-sandbox.md)（英文）。

| 元件 | 狀態 |
|------|------|
| Base64url 編碼與解碼 | 完成 |
| Base58 解碼 | 完成 |
| JSON 解析 | 完成 |
| JWS 精簡格式解析與 ES256 驗證、從 JWK 讀取 P-256 金鑰 | 完成 |
| 從 did:key 識別碼讀取 P-256 金鑰 | 完成 |
| SD-JWT 解析 | 完成 |
| 發行端簽章驗證（ES256） | 完成 |
| Disclosure 雜湊值檢查 | 完成 |
| 持有人金鑰綁定 | 完成 |
| 憑證驗證：發行端簽章、有效期間、持有人綁定、Disclosure | 完成 |
| 憑證出示驗證：持有人簽章、audience、nonce、所含的每一張憑證 | 完成 |
| 命令列工具 | 完成 |
| 憑證狀態（撤銷與停用） | 不檢查。回傳狀態清單項目，由呼叫端查驗。 |
| 發行端信任清單 | 不檢查。回傳發行端識別碼，由呼叫端查詢。 |
| 憑證 Schema | 不檢查。回傳 Schema 識別碼，由呼叫端查驗。 |

## 目標

數位憑證皮夾的官方驗證端是一組 Java 服務。本函式庫希望用可攜的 C99、不配置堆積記憶體的方式提供相同的檢查，
讓嵌入式設備可以驗證憑證，其他程式語言也能透過 binding 使用。目前做到什麼程度，請見
[函式庫對平台的需求](#函式庫對平台的需求)。

## 建置

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Debug -DTESTING_ENABLED=ON
cmake --build build
ctest --test-dir build
```

測試需要 GoogleTest 與 C++17 編譯器；函式庫本身需要 C99 編譯器與 hosted 環境的 C 標準函式庫標頭檔，詳見
[函式庫對平台的需求](#函式庫對平台的需求)。

加上 `-DTOOLS_ENABLED=ON` 會一併建置命令列工具 `build/tools/twdiw-verify-cli`，預設不建置。若同時加上
`-DTESTING_ENABLED=ON`，`ctest` 也會用 `tools/twdiw-verify-cli/tests/fixtures` 內的檔案測試這個工具。

### 安裝與連結

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build
cmake --install build --prefix /usr/local
```

這會把靜態函式庫安裝為 `lib/libtwdiw-verify.a`，標頭檔安裝在 `include/twdiw`，兩者都位於 prefix 之下。加上
`-DTOOLS_ENABLED=ON` 時，命令列工具會安裝為 `bin/twdiw-verify-cli`。安裝內容不含 CMake 套件設定檔，也不含
pkg-config 檔，所以程式要自行指定標頭檔路徑與靜態函式庫檔：

```bash
cc -I/usr/local/include app.c /usr/local/lib/libtwdiw-verify.a -o app
```

### 函式庫對平台的需求

本函式庫自己的原始碼（`lib/src`）不配置記憶體、不做輸入輸出，也不呼叫 C 標準函式庫的任何函式。但整個靜態函式庫
的需求不只如此，主要原因是 `lib/external` 內附的 HACL* 程式碼：

- **連結時需要的符號。** `nm -u libtwdiw-verify.a` 會列出 `malloc`、`calloc`、`free`、`memcpy` 與 `memset`。
  前三個配置函式是 `Hacl_Hash_SHA2.c` 的串流雜湊函式所引用的。本函式庫從不呼叫那些函式，所以執行時不會配置
  記憶體，但連結程式時這些符號必須能夠解析。只有在以 `-ffunction-sections` 編譯函式庫，並以 `--gc-sections`
  連結程式，讓連結器捨棄沒用到的函式時，才不需要它們。`memcpy` 與 `memset` 則一定需要。啟用安全強化的編譯器
  還會加上自己的符號，例如 Ubuntu 的 gcc 會加上 `__stack_chk_fail` 與 `__memcpy_chk`；不開最佳化的建置還會引用
  `fprintf`、`exit` 與 `stderr`。
- **建置需要 hosted 環境的 C 標準函式庫。** 內附的 KaRaMeL 標頭檔會引入 `stdio.h`、`stdlib.h`、`string.h`，
  在 Linux 上還有 `endian.h`。freestanding 環境無法直接建置。
- **不能有另一份 HACL\*。** 靜態函式庫匯出 60 個全域的 `Hacl_*` 符號。同一個程式若再連結另一份 HACL*，這些
  符號會衝突。
- **堆疊。** 以數位憑證皮夾的憑證實測，開啟最佳化建置時，`twdiw_credential_verify` 使用 5.5 到 7.5 KB 的堆疊，
  `twdiw_presentation_verify` 使用 6 到 8 KB；不開最佳化時分別約為 9 KB 與 9.6 KB。其中大部分是 HACL* 程式碼
  用掉的。這些數字是在 x86-64 Linux 上以 gcc 11 與 clang 14 量測的，不是保證值：實際需求會隨編譯器、編譯選項與
  目標平台而變，堆疊空間吃緊時請在目標平台上實際量測。各函式的數字請見標頭檔。
- **測試過的平台。** 只測試過 x86-64 Linux 上的 gcc 11 與 clang 14。MSVC、32 位元、big-endian 與 freestanding
  的目標平台都沒有測試過，雖然建置檔中有針對 MSVC 的分支。

## 使用方式

### 在 C 程式中使用

本函式庫不配置記憶體。呼叫端提供由三個陣列組成的工作區（workspace），驗證結果會指向這些陣列。下列巨集算出的
大小，對不超過指定長度的憑證一定足夠。這些是上限：數位憑證皮夾的憑證實際需要的文字空間約為其長度的 1.4 倍，
揭露 30 個欄位時需要 128 個 token。工作區太小時會回傳 `TWDIW_ERROR_INSUFFICIENT_BUFFER_SIZE`，不會寫超出陣列範圍。

```c
#include <twdiw/twdiw.h>

#define MAX_CREDENTIAL_LENGTH 8192U

static char                      text[TWDIW_CREDENTIAL_MAX_TEXT_SIZE(MAX_CREDENTIAL_LENGTH)];
static twdiw_json_token_t        tokens[TWDIW_CREDENTIAL_MAX_TOKENS(MAX_CREDENTIAL_LENGTH)];
static twdiw_sd_jwt_disclosure_t disclosures[TWDIW_CREDENTIAL_MAX_DISCLOSURES(MAX_CREDENTIAL_LENGTH)];

twdiw_error_t verify(const char* credential_text, size_t length, int64_t now);

twdiw_error_t
verify(const char* credential_text, size_t length, int64_t now)
{
  twdiw_verify_workspace_t workspace  = { 0 };
  twdiw_credential_t       credential = { 0 };

  workspace.text             = text;
  workspace.text_size        = sizeof(text);
  workspace.tokens           = tokens;
  workspace.tokens_size      = sizeof(tokens) / sizeof(tokens[0]);
  workspace.disclosures      = disclosures;
  workspace.disclosures_size = sizeof(disclosures) / sizeof(disclosures[0]);

  twdiw_error_t result = twdiw_credential_verify(credential_text, length, now, NULL, &workspace, &credential);

  if (result != TWDIW_SUCCESS)
  {
    return result;
  }

  for (size_t i = 0U; i < credential.claim_count; ++i)
  {
    twdiw_sd_jwt_claim_t claim = { 0 };

    result = twdiw_credential_get_claim(&credential, i, &claim);

    if (result != TWDIW_SUCCESS)
    {
      return result;
    }
  }

  return TWDIW_SUCCESS;
}
```

`now` 是目前時間，以 Unix epoch 起算的秒數表示。本函式庫沒有時鐘。驗證結果指向工作區與 `credential_text`，
使用結果的期間兩者都必須保留。

在迴圈內，`claim.name` 與 `claim.value` 是一個已揭露欄位的名稱與 JSON 值。函式回傳 `TWDIW_SUCCESS` 之後，還有需要
網路連線的工作要做：到信任清單查詢 `credential.issuer`，並依各自的狀態清單查驗 `credential.status` 的每一個項目。

憑證出示的驗證方式相同：使用 `twdiw_presentation_verify`、`TWDIW_PRESENTATION_MAX_*` 巨集、一個用來接收所含憑證的
`twdiw_credential_t` 陣列，以及填入該次請求的 audience 與 nonce 的選項。
[lib/include/twdiw/verify.h](lib/include/twdiw/verify.h) 依執行順序列出每一項檢查，以及各項失敗時回傳的錯誤碼。

### 在命令列使用

```bash
cmake -S . -B build -DTOOLS_ENABLED=ON
cmake --build build

./build/tools/twdiw-verify-cli credential.txt
./build/tools/twdiw-verify-cli presentation.txt --audience "<請求的 client_id>" --nonce "<請求的 nonce>"
```

這個工具從檔案或標準輸入讀取一張憑證或一份憑證出示，並忽略前後的空白字元。它會印出發行端識別碼、有效期間、
狀態清單項目、持有人金鑰與已揭露的欄位，接著說明哪些項目沒有檢查，最後一行是 `RESULT: VALID` 或
`RESULT: INVALID (<原因>)`：

```
$ ./build/tools/twdiw-verify-cli tools/twdiw-verify-cli/tests/fixtures/credential-tampered.txt --now 1781000000
Input: credential, 2520 characters (kind decided from the input)
Verified at: 1781000000 (2026-06-09T10:13:20Z) (given with --now)
Clock skew allowed, in seconds: 0

Nothing is shown from an input that failed verification.

NOT CHECKED: issuer trust, revocation, suspension and the credential schema.
...
RESULT: INVALID (Invalid signature.)
```

| 選項 | 說明 |
|------|------|
| `--now <秒數>` | 驗證時採用的時間，以 Unix epoch 起算的秒數表示。預設為系統時間。`Verified at` 那一行會註明採用的是哪一個。 |
| `--clock-skew <秒數>` | 提供時間的時鐘與發行端或皮夾的時鐘之間可容許的誤差。憑證或憑證出示在有效期間開始前這麼多秒內、結束後這麼多秒內仍會被接受。預設為 0，與函式庫相同；`Clock skew allowed` 那一行會顯示採用的值。若手機的時鐘稍微快了一點，不加這個選項時，剛產生的憑證出示會得到 `Not yet valid`。 |
| `--credential`、`--presentation` | 指定輸入的種類。未指定時，含有 `~` 或標頭的 `typ` 為 `vc+sd-jwt` 的輸入視為憑證，其他 compact serialization 格式的 JWS 視為憑證出示。兩者皆非的輸入會被拒絕。 |
| `--audience <文字>`、`--nonce <文字>` | 憑證出示必須帶有的 audience 與 nonce。驗證憑證出示時兩者都必須提供。 |
| `--skip-audience-check`、`--skip-nonce-check` | 接受任何 audience 或任何 nonce 的憑證出示。僅適用於皮夾在沒有請求的情況下產生的憑證出示，例如透過 NFC 傳送時。 |

結束代碼為 0 表示輸入有效，1 表示函式庫拒絕該輸入，2 表示無法進行驗證：參數錯誤、檔案無法讀取、輸入是空的、
輸入超過 256 KiB，或未指定種類而輸入既不是憑證也不是憑證出示。憑證內容中的控制字元、不可見字元與改變文字方向的
字元，會以 `\u202E` 這類跳脫序列印出。這個工具不使用網路。

## 檢查與未檢查的項目

對憑證離線檢查的項目：

- 文字是數位憑證皮夾所用格式的 SD-JWT：一個 JWT 加上它的 Disclosure。
- 發行端識別碼 `iss` 是帶有 P-256 金鑰的 `did:key`，且 ES256 簽章可用該金鑰驗證。金鑰只取自識別碼，不讀取標頭的
  `jku` 與 `kid`，也絕不下載金鑰。
- 標頭的 `typ` 為 `vc+sd-jwt`。
- 每一個 Disclosure 的雜湊值都在發行端簽署的 `_sd` 陣列中，因此每個已揭露的欄位都出自發行端。
- 呼叫端提供的時間落在 `nbf` 到 `exp` 的有效期間內。
- 持有人識別碼 `sub` 與 `cnf.jwk` 帶有相同的 P-256 金鑰。
- `vc.type`、`vc.credentialStatus`，以及存在時的 `vc.credentialSchema`，格式正確。

對憑證出示離線檢查的項目：

- ES256 簽章可用持有人識別碼 `sub` 的金鑰驗證，且 `iss` 帶有相同的金鑰。
- 標頭的 `typ` 為 `JWT`，且呼叫端提供的時間落在有效期間內。
- 所含的每一張憑證都通過上述檢查，並且綁定到簽署這份憑證出示的金鑰。
- `aud` 與 `nonce` 等於呼叫端預期的 audience 與 nonce，除非呼叫端關閉這兩項檢查。

未檢查的項目。以下各項都需要網路連線，由呼叫端負責：

- **發行端是否受信任。** 驗證憑證所用的金鑰來自憑證本身，所以任何人都能做出一張通過驗證的憑證。呼叫端必須到
  數位憑證皮夾的信任清單查詢發行端識別碼，只有狀態為 1 時才能接受。
- **撤銷與停用。** 呼叫端必須下載憑證所列的每一份狀態清單，驗證該清單，並讀取憑證索引位置的位元。
- **憑證 Schema。** 已揭露的欄位不會與該憑證類型的 Schema 比對。
- **nonce 重複使用。** 本函式庫不記錄看過的 nonce。呼叫端必須為每一次請求產生新的 nonce，並且只接受一次。

因此，驗證成功只表示輸入是真實且格式正確的，不表示應該接受它。

不要求的項目。數位發展部的驗證端會拒絕沒有 `nonce`、標頭沒有 `jku` 與 `kid`，或沒有 `vc.credentialSchema` 的
憑證。本函式庫會接受，因為這些欄位都不參與此處所做的檢查。

選擇性揭露只支援數位憑證皮夾發行端實際使用的位置：`vc.credentialSubject` 的 `_sd` 陣列。陣列元素的 Disclosure、
已揭露值內部的 Disclosure，以及接在 Disclosure 之後的 key binding JWT，都會以不支援為由拒絕。

## 程式碼的檢查方式

請見[英文版 README](README.md#how-the-code-is-checked)。

### 貢獻前的檢查

CI 以 clang-format 15 檢查格式，其他版本排出來的結果可能有出入，所以請使用相同的版本：
`CLANG_FORMAT=/usr/bin/clang-format-15 ./scripts/run-clang-format.sh`。沒有設定 `CLANG_FORMAT` 時，腳本會執行
`/usr/bin/clang-format`，不論它是哪一個版本。腳本會直接改寫原始碼的格式，之後只要 `git diff` 顯示任何變更就
視為失敗，所以請在沒有未提交變更的工作目錄上執行：未提交的變更也會被當成差異回報。`.githooks/pre-commit` 會在
每次提交前檢查已暫存的檔案，不會改動任何檔案。它要先以 `git config core.hooksPath .githooks` 啟用才會生效，
而且固定執行 `/usr/bin/clang-format`。

## 授權

Apache License 2.0，詳見 [LICENSE](LICENSE)。
