# twdiw-verify

用來驗證數位憑證皮夾（Taiwan Digital Identity Wallet）憑證的 C 函式庫。

**非官方。** 本函式庫與數位發展部無關，也未經其認可。

[English](README.md)

## 目前狀態

開發初期。本函式庫已可離線驗證憑證與憑證出示（presentation）：簽章、有效期間、持有人綁定、Disclosure，
以及出示內容的 audience 與 nonce。呼叫端提供已下載的狀態清單與自己信任的狀態清單金鑰時，函式庫也會驗證該清單，
並讀出憑證是否已被撤銷或停用。另附一個命令列工具，可將檔案中的憑證或憑證出示交給函式庫驗證；若提供狀態清單
檔案，也會一併查驗。在這些函式之上另有一層精簡的介面，輸入是文字，輸出是一份 JSON 文件，方便其他程式語言包裝
本函式庫，詳見[給各語言的綁定使用](#給各語言的綁定使用)。

**本函式庫不使用網路，所以不檢查發行端是否受信任，撤銷與停用也只依呼叫端提供的狀態清單查驗。** 驗證成功時會回傳
發行端識別碼與每張憑證的狀態清單項目。下載各份狀態清單、取得簽署清單的金鑰，以及判斷該金鑰是否可信，仍由
呼叫端負責。詳見[檢查與未檢查的項目](#檢查與未檢查的項目)。

**本函式庫已用數位發展部沙盒發行的一張憑證、該憑證的狀態清單，以及皮夾 App 對該憑證所做的一次憑證出示測試過。** 2026 年 12 月 16 日，
命令列工具驗證了一張沙盒憑證的簽章部分：發行端簽章、有效期間與持有人綁定。
同一天，工具也依這張憑證的撤銷清單查驗了它：清單是從憑證的狀態清單項目所列位址下載的，金鑰集則是從清單標頭所列位址
下載的。清單通過驗證，這張憑證的位元沒有設定，結果為有效。
同一天，工具還驗證了 iPhone 上的皮夾 App 對這張憑證所做、由測試用驗證端接收的一次憑證出示：持有人簽章、與憑證的綁定、audience、nonce，以及兩個揭露的欄位。
已撤銷的憑證、有位元已設定的狀態清單、停用清單，以及 Android App 的憑證出示，都尚未以實際資料測試過。
測試中的憑證、憑證出示與狀態清單都是合成資料，依照
[docs/credential-format.md](docs/credential-format.md) 的格式產生，而該文件是閱讀數位發展部的原始碼整理而成。這幾次測試的經過與重做的方法，請見
[docs/testing-with-the-sandbox.md](docs/testing-with-the-sandbox.md)（英文）。

| 元件 | 狀態 |
|------|------|
| Base64url 編碼與解碼 | 完成 |
| 含填充字元的 Base64 解碼 | 完成 |
| GZIP 解壓縮（inflate 由 puff 提供） | 完成 |
| Base58 解碼 | 完成 |
| JSON 解析 | 完成 |
| JWS 精簡格式解析與 ES256 驗證、從 JWK 讀取 P-256 金鑰 | 完成 |
| 從 did:key 識別碼讀取 P-256 金鑰 | 完成 |
| 依金鑰識別碼從 JWK Set 讀取 P-256 金鑰 | 完成 |
| SD-JWT 解析 | 完成 |
| 發行端簽章驗證（ES256） | 完成 |
| Disclosure 雜湊值檢查 | 完成 |
| 持有人金鑰綁定 | 完成 |
| 憑證驗證：發行端簽章、有效期間、持有人綁定、Disclosure | 完成 |
| 憑證出示驗證：持有人簽章、audience、nonce、所含的每一張憑證 | 完成 |
| 狀態清單查驗：簽章、有效期間、位址、用途，以及憑證對應的位元 | 完成 |
| 命令列工具 | 完成 |
| 憑證狀態（撤銷與停用） | 依呼叫端提供的狀態清單與狀態清單金鑰離線查驗。兩者的下載，以及金鑰是否可信，由呼叫端負責。 |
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
的需求不只如此，原因是 `lib/external` 內附的程式碼：負責密碼運算的 HACL*，以及用來解壓縮狀態清單位元串的
puff（zlib 的 contrib 目錄所附的 inflate 實作）：

- **連結時需要的符號。** `nm -u libtwdiw-verify.a` 會列出 `malloc`、`calloc`、`free`、`memcpy` 與 `memset`。
  前三個配置函式是 `Hacl_Hash_SHA2.c` 的串流雜湊函式所引用的。本函式庫從不呼叫那些函式，所以執行時不會配置
  記憶體，但連結程式時這些符號必須能夠解析。只有在以 `-ffunction-sections` 編譯函式庫，並以 `--gc-sections`
  連結程式，讓連結器捨棄沒用到的函式時，才不需要它們。`memcpy` 與 `memset` 則一定需要。啟用安全強化的編譯器
  還會加上自己的符號，例如 Ubuntu 的 gcc 會加上 `__stack_chk_fail` 與 `__memcpy_chk`；不開最佳化的建置還會引用
  `fprintf`、`exit` 與 `stderr`。
- **`setjmp` 與 `longjmp`。** 壓縮資料不完整時，puff 以 `longjmp` 跳離，所以靜態函式庫還會引用 `_setjmp` 與
  `longjmp`；啟用安全強化時則是 `__longjmp_chk`。只有 `twdiw_gzip_decompress`、`twdiw_gzip_initialize` 與
  `twdiw_status_list_check` 會執行到這段程式碼。沒有 `setjmp` 與 `longjmp` 的平台，無法直接連結狀態清單的查驗功能。
- **可寫入的靜態儲存空間，以及多執行緒的程式必須先呼叫 `twdiw_gzip_initialize`。** puff 把 deflate 固定編碼的表格
  放在約 750 位元組的靜態儲存空間裡，第一次解壓縮用到這些表格的區塊時才建立。函式庫的其他部分都只使用呼叫端
  提供的記憶體。若某次呼叫在解壓縮位元串之前就失敗，或位元串裡沒有這種區塊，表格就不會建立。兩個執行緒若同時
  解壓縮各自的第一個這種區塊，就會同時寫入表格，表格可能從此一直是錯的，直到程式結束；之後狀態清單會被拒絕，
  若位元串的檢查碼沒有攔下錯誤，還會被讀錯。**多執行緒的程式必須先由一個執行緒呼叫一次 `twdiw_gzip_initialize`，
  之後其他執行緒才可以呼叫 `twdiw_gzip_decompress` 或 `twdiw_status_list_check`。** 這個函式會解壓縮函式庫內附的
  一小段資料，所以它返回時表格已經建立，之後只會被讀取。重複呼叫並無妨礙。單執行緒的程式不需要呼叫它。
- **建置需要 hosted 環境的 C 標準函式庫。** 內附的 KaRaMeL 標頭檔會引入 `stdio.h`、`stdlib.h`、`string.h`，
  在 Linux 上還有 `endian.h`。freestanding 環境無法直接建置。
- **不能有另一份 HACL\* 或 puff。** 靜態函式庫匯出 60 個全域的 `Hacl_*` 符號，以及 `puff` 這個符號。同一個程式
  若再連結另一份 HACL* 或 puff，這些符號會衝突。zlib 本身並不定義 `puff`。
- **堆疊。** 以數位憑證皮夾的憑證實測，開啟最佳化建置時，`twdiw_credential_verify` 使用 5.5 到 7.5 KB 的堆疊，
  `twdiw_presentation_verify` 使用 6 到 8 KB；不開最佳化時分別約為 9 KB 與 9.6 KB。其中大部分是 HACL* 程式碼
  用掉的。以數位憑證皮夾的狀態清單實測，`twdiw_status_list_check` 在開啟最佳化時使用 5.3 到 7.5 KB，不開時約為
  8.7 KB：它最深的部分同樣是簽章驗證，而在簽章驗證之後執行的解壓縮用得比較少，開啟最佳化時為 2 到 2.7 KB，
  不開時為 1.3 到 2.1 KB。這些數字是在 x86-64 Linux 上以 gcc 11 與 clang 14 量測的，不是保證值：實際需求會隨編譯器、編譯選項與
  目標平台而變，堆疊空間吃緊時請在目標平台上實際量測。各函式的數字請見標頭檔。給各語言綁定使用的函式，比它們
  所呼叫的函式多用 0.2 到 0.8 KB。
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
網路連線的工作要做：到信任清單查詢 `credential.issuer`，並依各自的狀態清單查驗 `credential.status` 的每一個項目，
作法見[查驗撤銷與停用](#查驗撤銷與停用)。

憑證出示的驗證方式相同：使用 `twdiw_presentation_verify`、`TWDIW_PRESENTATION_MAX_*` 巨集、一個用來接收所含憑證的
`twdiw_credential_t` 陣列，以及填入該次請求的 audience 與 nonce 的選項。
[lib/include/twdiw/verify.h](lib/include/twdiw/verify.h) 依執行順序列出每一項檢查，以及各項失敗時回傳的錯誤碼。

### 查驗撤銷與停用

`credential.status` 的每一個項目都指出一份狀態清單：清單的位址、憑證在清單中的索引，以及清單的用途
（`revocation` 為撤銷，`suspension` 為停用）。呼叫端下載發行端在該位址提供的內容，並取得簽署清單的金鑰，其餘的
工作由函式庫離線完成：先驗證清單的簽章，之後才讀取清單的內容；接著檢查清單的有效期間，確認清單的位址與用途
和該項目相符，解壓縮位元串，最後讀出憑證對應的位元。

```c
#include <twdiw/twdiw.h>

#define MAX_STATUS_LIST_LENGTH 4096U

static char               list_text[TWDIW_STATUS_LIST_MAX_TEXT_SIZE(MAX_STATUS_LIST_LENGTH)];
static twdiw_json_token_t list_tokens[TWDIW_STATUS_LIST_MAX_TOKENS(MAX_STATUS_LIST_LENGTH)];
static byte_t             list_bytes[TWDIW_STATUS_LIST_MAX_BYTES_SIZE(MAX_STATUS_LIST_LENGTH)];

bool is_in_good_standing(
  const twdiw_credential_status_t* status,
  const char*                      answer,
  size_t                           answer_length,
  const byte_t*                    status_list_key,
  int64_t                          now);

bool
is_in_good_standing(
  const twdiw_credential_status_t* status,
  const char*                      answer,
  size_t                           answer_length,
  const byte_t*                    status_list_key,
  int64_t                          now)
{
  twdiw_status_list_workspace_t workspace = { 0 };
  twdiw_slice_t                 token     = { 0 };
  bool                          is_set    = true;

  workspace.text        = list_text;
  workspace.text_size   = sizeof(list_text);
  workspace.tokens      = list_tokens;
  workspace.tokens_size = sizeof(list_tokens) / sizeof(list_tokens[0]);
  workspace.bytes       = list_bytes;
  workspace.bytes_size  = sizeof(list_bytes);

  if (answer_length > MAX_STATUS_LIST_LENGTH)
  {
    return false;
  }

  if (twdiw_status_list_get_token(answer, answer_length, list_tokens, workspace.tokens_size, &token) != TWDIW_SUCCESS)
  {
    return false;
  }

  const twdiw_error_t result = twdiw_status_list_check(
    token.text,
    token.length,
    status_list_key,
    TWDIW_ES256_PUBLIC_KEY_SIZE,
    status,
    now,
    NULL,
    &workspace,
    &is_set);

  return (result == TWDIW_SUCCESS) && !is_set;
}
```

`answer` 是發行端在 `status->list` 這個位址提供的內容：一個 JSON 物件，其 `statusList` 成員就是狀態清單（一個 JWT）。
`status_list_key` 是清單必須以它簽署的 P-256 金鑰，先 X 後 Y。每張憑證的每一個項目都要呼叫一次；只有全部回傳
true，這張憑證的狀態才算正常。

若程式會從多個執行緒查驗狀態清單，必須先由一個執行緒呼叫一次 `twdiw_gzip_initialize`，之後其他執行緒才可以呼叫
`twdiw_status_list_check` 或 `twdiw_gzip_decompress`。詳見[函式庫對平台的需求](#函式庫對平台的需求)。

這項查驗採取失敗即拒絕的作法。只有函式回傳 `TWDIW_SUCCESS` 且位元為 0 時，`is_set` 才是 false。其他任何結果都
表示狀態不明，而狀態不明的憑證不應接受。

狀態清單金鑰不是發行端識別碼的金鑰。狀態清單的標頭會指出它：`jku` 是金鑰集（JWK Set）的位址，金鑰集是一個帶有
`keys` 陣列的 JSON 物件；`kid` 則是其中那把金鑰的識別碼。金鑰集下載後先以 `twdiw_json_parse` 解析，再用
`twdiw_jwk_set_get_es256_public_key` 依識別碼讀出金鑰。這把金鑰是否可信，函式庫不做判斷。從清單自己指出的位址
取得的金鑰，本身不能證明什麼，所以呼叫端必須有理由信任該位址，或另有管道取得這把金鑰。

位元串解壓縮後最多可以有 64 KiB（`TWDIW_STATUS_LIST_MAX_SIZE`），是發行端所寫的 16 KiB 的四倍。解壓縮後超過這個
大小的清單會被拒絕，而且不論工作區有多少記憶體，都不會寫超過這個上限。以上述巨集決定大小的工作區一定足夠。
只針對數位憑證皮夾的清單時，工作區可以小得多：文字空間約為清單長度的 1.3 倍、64 個 token，以及位元串的 16 KiB
再加上它壓縮後的數十個位元組。
[lib/include/twdiw/status/status_list.h](lib/include/twdiw/status/status_list.h) 依執行順序列出每一項檢查，以及各項
失敗時回傳的錯誤碼。

### 給各語言的綁定使用

上述函式回傳的是結構，結構裡的指標指向呼叫端管理的記憶體，要從其他程式語言包裝相當繁瑣。
[lib/include/twdiw/simple/simple.h](lib/include/twdiw/simple/simple.h) 是架在它們之上的一層精簡介面，各語言的綁定
（binding）都只包裝這一層。這些函式的參數只有數字，以及附帶長度的文字指標，不傳遞結構，也不使用 callback，
結果則是一份 JSON 文件。所有文字都是 UTF-8，所有長度都是位元組數，不是字元數：

| 函式 | 功能 |
|------|------|
| `twdiw_simple_credential_verify` | 驗證一張憑證。 |
| `twdiw_simple_presentation_verify` | 驗證一份憑證出示與其中的憑證。可用旗標略過 audience 或 nonce 的比對。最多接受 16 張憑證。 |
| `twdiw_simple_status_list_check` | 依一份狀態清單查驗一個狀態清單項目。清單可以是發行端回應的內容或其中的 token，金鑰可以是單一 JWK 或 JWK Set。 |
| `twdiw_simple_*_get_work_size`、`twdiw_simple_*_get_json_size` | 依輸入的長度算出兩個緩衝區的大小。 |
| `twdiw_simple_initialize` | 讓函式庫可以在多執行緒的程式中使用。 |
| `twdiw_simple_get_version`、`twdiw_simple_get_error_name` | 回傳函式庫的版本，以及結果代碼的名稱。版本取自 [lib/include/twdiw/version.h](lib/include/twdiw/version.h)，所以不論用什麼方式建置原始碼都能得知。 |

**兩個緩衝區。** 每次呼叫需要一個工作緩衝區和一個存放文件的緩衝區，都由呼叫端提供。先向計算大小的函式取得
大小，配置記憶體，呼叫，讀取文件，再釋放：

```c
size_t  work_size   = twdiw_simple_credential_get_work_size(length);
size_t  json_size   = twdiw_simple_credential_get_json_size(length);
byte_t* work        = malloc(work_size);
char*   json        = malloc(json_size);
size_t  json_length = 0U;

int32_t result = twdiw_simple_credential_verify(text, length, now, 0U, work, work_size, json, json_size, &json_length);
```

這些大小是上限：憑證的每個位元組約需 82 位元組的工作緩衝區與 12 位元組的文件空間，所以依這些大小呼叫時，
絕不會回報緩衝區太小。工作緩衝區只是暫存空間：它必須是可寫入的記憶體，大小至少是要求的大小，而且呼叫期間
不能有其他程式碼讀取或寫入。原本設想的用法是向記憶體配置器要一塊記憶體。它可以從任何位址開始，因為函式庫會
自行對齊放在裡面的資料；它不需要初始化，呼叫結束後也沒有任何東西指向它。工作緩衝區比要求的小時，函式會拒絕，
而且完全不會寫入。存放文件的緩衝區太小時，得到的是空字串，絕不會是被截斷的文件。

**一份文件。** 文件是一個只有一行、不含多餘空白字元的 JSON 物件，成員的順序固定，所以兩份文件可以逐位元組
比對。文件的開頭是
`valid`、`error`、`error_code` 與 `message`。`valid` 為 `false` 時就只有這四個成員：被函式庫拒絕的輸入，其內容
絕不會寫進文件。

```json
{"valid":false,"error":"TWDIW_ERROR_INVALID_SIGNATURE","error_code":6,"message":"Invalid signature."}
```

`valid` 為 `true` 時，後面接著驗證過的資料。以下是憑證的文件，經過刪節並折行：

```json
{"valid":true,"error":"TWDIW_SUCCESS","error_code":0,"message":"Successful operation.",
 "issuer":"did:key:z2dmzD81...","subject":"did:key:z2dmzD81...","id":"https://issuer.example/api/credential/...",
 "not_before":1767225600,"expires_at":1798761599,"types":["VerifiableCredential","ExampleMemberCredential"],
 "schema":"https://issuer.example/api/schema/ExampleMemberCredential",
 "status":[{"list":"https://issuer.example/api/status-list/ExampleMemberCredential/r0","index":"7","purpose":"revocation"}],
 "holder_public_key":"4267411d...","claims":[{"name":"memberId","value":"A000000001"},{"name":"age","value":30}]}
```

`claims` 陣列依照憑證裡 Disclosure 的順序排列。欄位的值就是 Disclosure 裡的 JSON 值，不會再包成字串。它是
發行端寫出的 JSON，函式庫只是複製，不會重新寫過。唯一的更動是去掉字串以外的空白字元，也就是 JSON 允許出現在
值的各部分之間的空格、Tab、換行（LF）與歸位（CR）。其餘內容逐位元組保留：數字維持原本的寫法，字串維持原本的
跳脫序列與字串裡的空白字元，物件的成員維持原本的順序，重複的成員名稱也照樣保留。因此，值裡可能有 JSON 讀取器
無法原樣保存的內容，例如超出 double 範圍的數字 `1e999`，或出現兩次的同一個成員名稱；需要完全依照原樣取得值的
綁定，應該把它當成文字保存。值最多可以有 32 層巢狀的陣列與物件，從值本身算起。憑證若有更深的值，會以
`TWDIW_ERROR_UNSUPPORTED` 拒絕，所以每份文件都不超過 37 層，是常見的 JSON 讀取器在預設設定下都能接受的深度。

憑證出示的文件有 `holder`、`audience`、
`nonce`、`id`、`not_before`、`expires_at`、`holder_public_key` 與 `credentials`；`credentials` 是物件的陣列，
每個物件有憑證文件中從 `issuer` 開始的成員。狀態清單查驗的文件多一個成員 `set`。這時 `valid` 表示查驗本身是否
成功，只有查驗成功而且位元為 0 時，`set` 才是 `false`：任何失敗都會讓 `set` 為 `true`，所以只看 `set` 的呼叫端
在失敗時也會採取保守的結果。

每個函式的回傳值就是文件裡的 `error_code`。和底層的函式一樣，文件有效並不代表應該接受：發行端是否受信任、
schema，以及狀態清單與金鑰的下載，仍由呼叫端負責，詳見[檢查與未檢查的項目](#檢查與未檢查的項目)。

**執行緒。** 多執行緒的程式必須先由一個執行緒呼叫一次 `twdiw_simple_initialize`，之後其他執行緒才可以呼叫
`twdiw_simple_status_list_check`。在那之後，每個函式都可以由多個執行緒同時呼叫，只要每次呼叫使用各自的緩衝區。
單執行緒的程式不需要呼叫它。

**共用的測試資料。** [testdata](testdata) 資料夾裡有輸入檔、一份列出各個案例及其參數的清單（manifest），
以及每個案例預期得到的文件。單元測試把每個案例交給 C 函式執行，命令列工具的測試則以 `--json` 執行。每一種語言的
綁定都必須逐位元組產生相同的文件，這樣各語言的判定結果才會一致。格式請見
[testdata/README.md](testdata/README.md)（英文）。

### 在其他程式語言中使用

各語言的綁定放在 [bindings](bindings) 資料夾，每種語言一個子資料夾。每個綁定都只包裝上述這一層介面，
並且逐位元組重現共用測試資料的結果。綁定共同遵守的規則請見 [bindings/README.md](bindings/README.md)。
要為其他語言新增綁定，請參考 [bindings/ADDING-A-BINDING.md](bindings/ADDING-A-BINDING.md)（英文）。

| 語言 | 狀態 |
|------|------|
| TypeScript 與 JavaScript | 已可使用，位於 [bindings/typescript](bindings/typescript)：以 WebAssembly 執行本函式庫，可用於 Node、瀏覽器、Deno 與 Bun。 |
| Python | 已可使用，位於 [bindings/python](bindings/python)：安裝套件時把本函式庫編譯成擴充模組，可用於 Python 3.10 以上的版本。 |
| Rust | 已可使用，位於 [bindings/rust](bindings/rust)：建置 crate 時把本函式庫一併編譯進去，執行時沒有其他相依套件，可用於 Rust 1.85 以上的版本。 |
| Java 與 Kotlin | 已可使用，位於 [bindings/java](bindings/java)：建置時把本函式庫編譯成原生函式庫並放進 jar，透過 JNI 呼叫，執行時沒有其他相依套件，可用於 Java 11 以上的版本。 |
| Go | 已可使用，位於 [bindings/go](bindings/go)：建置套件時由 cgo 把本函式庫一併編譯進去，除了標準函式庫之外沒有其他相依套件，可用於 Go 1.21 以上的版本。 |
| C# 與 .NET | 已可使用，位於 [bindings/dotnet](bindings/dotnet)：建置時把本函式庫編譯成原生函式庫並放進套件，透過 P/Invoke 呼叫，執行時沒有其他相依套件，可用於 .NET 8 以上的版本。 |
| 其他語言 | 規劃中。 |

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
| `--status-list <檔案>` | 從狀態清單項目所列位址下載的狀態清單：發行端回應的內容，或其中的 JWT。屬於這份清單的每一個狀態清單項目都會依它查驗，項目下方的 `Status:` 那一行會說明其位元是否已設定。這個選項最多可以給 8 次，每份清單一次，並且必須搭配 `--status-key`。若有好幾份清單屬於同一個項目，工具會全部讀取，只要其中任何一份的位元已設定，該項目的位元就算已設定。 |
| `--status-key <檔案>` | 狀態清單必須以它簽署的金鑰：單一 JWK，或金鑰集（也就是發行端在狀態清單標頭的 `jku` 位址所提供的內容）。工具直接採用這把金鑰，它是否可信由使用者自行判斷。 |
| `--status-kid <文字>` | 狀態清單金鑰在金鑰集中的金鑰識別碼。預設採用各份狀態清單標頭的 `kid`。若 `--status-key` 給的檔案是單一 JWK，使用這個選項會被視為錯誤，因為沒有金鑰集可以查找這個識別碼。 |
| `--json` | 只輸出一行 JSON，不輸出其他內容：也就是函式庫對同一份輸入交給各語言綁定的文件，詳見[給各語言的綁定使用](#給各語言的綁定使用)。結束代碼不變。這時不會連同憑證一併查驗狀態清單，所以不接受 `--status-list`。這時若以負號給定 Unix epoch 之前的時間，工具會把它交給函式庫，由文件指出錯誤。 |
| `--status-check` | 輸入是一份狀態清單（發行端回應的內容或其中的 token），要依它查驗一個狀態清單項目。必須搭配 `--json`、`--status-key`、`--entry-list`、`--entry-index` 與 `--entry-purpose`，也可以加上 `--status-kid`。只有清單被接受而且該項目的位元未設定時，結束代碼才是 0。 |
| `--entry-list <文字>`、`--entry-index <數字>`、`--entry-purpose <文字>` | 以 `--status-check` 查驗狀態清單時所依據的狀態清單項目：清單的位址、索引與用途。 |

沒有 `--status-list` 時，工具不查驗任何狀態清單，並會如實說明。有這個選項時，工具從檔案讀取清單，把每張憑證的
每一個狀態清單項目，拿去和位址與用途都相符的那份清單比對；只要有位元已設定，或清單被拒絕而使狀態不明，結果就是
無效：

```
$ cd tools/twdiw-verify-cli/tests/fixtures
$ ../../../../build/tools/twdiw-verify-cli credential.txt --now 1781000000 \
    --status-list status-list-revocation-set.json --status-list status-list-suspension.txt \
    --status-key status-keys.json
...
  Status entry 1 of 2:
    List URL: https://issuer.example/api/status-list/ExampleMemberCredential/r0
    Index: 7
    Purpose: revocation
    Status: bit 1, SET in status list 1
  Status entry 2 of 2:
    List URL: https://issuer.example/api/status-list/ExampleMemberCredential/s0
    Index: 7
    Purpose: suspension
    Status: bit 0, not set in status list 2
...
NOT CHECKED: issuer trust, the origin of the status list key and the credential schema.
...
RESULT: INVALID (Revoked: the bit of a revocation entry is set in its status list.)
```

若所提供的清單都不屬於某個狀態清單項目，該項目會標示為 `NOT CHECKED`，並計入最後的說明中，但不會使結果變成無效。

若所提供的清單中有不只一份屬於同一個狀態清單項目，不論順序如何，工具都會全部讀取，並在該項目下方以 `Status lists:`
那一行說明。只要其中任何一份的位元已設定，該項目的位元就算已設定，所以位元未設定的舊清單不會蓋過位元已設定的
新清單。

結束代碼為 0 表示輸入有效；1 表示函式庫拒絕該輸入，或所提供的狀態清單顯示憑證已被撤銷或停用，或狀態清單本身
被拒絕；2 表示無法進行驗證：參數錯誤、檔案無法讀取、輸入是空的、輸入超過 256 KiB、未指定種類而輸入既不是憑證
也不是憑證出示、狀態清單檔案中沒有狀態清單，或無法從狀態金鑰檔案取得金鑰。憑證內容中的控制字元、不可見字元與改變文字方向的
字元，會以 `\u202E` 這類跳脫序列印出。這個工具不使用網路。

加上 `--json` 時，工具輸出的是函式庫的文件，而不是上述的報告：

```
$ cd testdata
$ ../build/tools/twdiw-verify-cli --json inputs/credential-tampered.txt --now 1781000000
{"valid":false,"error":"TWDIW_ERROR_INVALID_SIGNATURE","error_code":6,"message":"Invalid signature."}
$ ../build/tools/twdiw-verify-cli --json --status-check inputs/status-list-revocation.json \
    --status-key inputs/status-keys.json --now 1781000000 --entry-index 7 --entry-purpose revocation \
    --entry-list https://issuer.example/api/status-list/ExampleMemberCredential/r0
{"valid":true,"error":"TWDIW_SUCCESS","error_code":0,"message":"Successful operation.","set":false}
```

## 範例

[examples](examples) 資料夾為 Python 與 TypeScript 的綁定各提供一個小型的驗證端服務：顯示連結與 QR Code，接收皮夾
回傳的憑證出示，用綁定驗證，再把結果存進 SQLite 資料庫。每個範例只有幾個檔案，而且都依照同一份說明
[examples/SPEC.md](examples/SPEC.md)（英文）實作。[e2e](e2e) 資料夾裡的模擬皮夾會讓每個範例跑過同一組情境，
並把範例存下的文件，與命令列工具對同一份憑證出示輸出的文件逐位元組比對。

**這些範例只是示範，不是可以直接部署的服務。** 它們沒有經過安全強化，沒有登錄在任何信任清單，不檢查發行端是否
受信任，也不查驗撤銷與停用，不可以原樣開放到網際網路上。目前只用模擬皮夾測試過，尚未用實際的皮夾測試。
執行方式請見 [examples/README.md](examples/README.md)（英文）。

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

對呼叫端下載的狀態清單，以呼叫端提供的狀態清單金鑰離線檢查的項目：

- ES256 簽章可用該金鑰驗證。簽章驗證通過之前，不讀取清單的任何內容。
- 標頭的 `typ` 為 `JWT`，且呼叫端提供的時間落在清單 `nbf` 到 `exp` 的有效期間內。
- 清單以 `jti` 標明的自身識別碼，就是狀態清單項目所列的位址，而且清單的用途與該項目相同：撤銷清單不能用來查驗
  停用項目，別份清單也不能用來查驗這個項目。
- `vc.type` 含有 `StatusList2021Credential`。
- `encodedList` 是含填充字元的 Base64，解碼後是只有單一 member 的 GZIP 檔，其檢查碼與大小相符，且解壓縮後不超過
  64 KiB。
- 該項目的索引落在位元串之內。接著讀出索引位置的位元（每個位元組由最高位元算起）並回報。

未檢查的項目。以下各項都需要網路連線，由呼叫端負責：

- **發行端是否受信任。** 驗證憑證所用的金鑰來自憑證本身，所以任何人都能做出一張通過驗證的憑證。呼叫端必須到
  數位憑證皮夾的信任清單查詢發行端識別碼，只有狀態為 1 時才能接受。
- **狀態清單及其金鑰的下載。** 呼叫端必須下載憑證所列的每一份狀態清單，並針對每一個狀態清單項目交給
  `twdiw_status_list_check`。只要有任何位元已設定，或任何一次查驗失敗，就應該拒絕這張憑證。
- **狀態清單金鑰是否可信。** 清單是用呼叫端提供的金鑰驗證的。函式庫不讀取清單的 `jku` 與 `kid`，也不判斷這把
  金鑰是否屬於發行端。
- **狀態清單是否為最新版本。** 清單在有效期間結束前都會被接受，而發行端給的有效期間是一天。在憑證被撤銷之前
  下載的清單，在這段時間內仍然可以通過驗證。
- **憑證 Schema。** 已揭露的欄位不會與該憑證類型的 Schema 比對。
- **nonce 重複使用。** 本函式庫不記錄看過的 nonce。呼叫端必須為每一次請求產生新的 nonce，並且只接受一次。

因此，驗證成功只表示輸入是真實且格式正確的，不表示應該接受它。

不要求的項目。數位發展部的驗證端會拒絕沒有 `nonce`、標頭沒有 `jku` 與 `kid`，或沒有 `vc.credentialSchema` 的
憑證。本函式庫會接受，因為這些欄位都不參與此處所做的檢查。基於同樣的理由，沒有 `iss`、`sub` 或 `nonce`，或標頭
沒有 `jku` 與 `kid` 的狀態清單，數位發展部的驗證端會拒絕，本函式庫則會接受。

`encodedList` 解碼後若不是 GZIP 資料，數位發展部的讀取端會直接把它當成位元串。本函式庫會拒絕，因為發行端一律會
壓縮位元串。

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
