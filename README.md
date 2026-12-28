<p align="center"><b>twdiw-verify</b></p>

<p align="center">
數位憑證皮夾憑證與憑證出示的獨立、可嵌入式驗證函式庫
</p>

<p align="center">
<b>繁體中文</b> · <a href="README.en.md">English</a>
</p>

<p align="center">
<a href="https://github.com/Biglup/twdiw-verify/actions/workflows/unit-test.yml"><img src="https://github.com/Biglup/twdiw-verify/actions/workflows/unit-test.yml/badge.svg" alt="Build and Unit Tests"></a>
<a href="https://github.com/Biglup/twdiw-verify/actions/workflows/static-code-analysis.yml"><img src="https://github.com/Biglup/twdiw-verify/actions/workflows/static-code-analysis.yml/badge.svg" alt="Static Code Analysis"></a>
<a href="https://github.com/Biglup/twdiw-verify/actions/workflows/formal-verification.yml"><img src="https://github.com/Biglup/twdiw-verify/actions/workflows/formal-verification.yml/badge.svg" alt="Formal Verification"></a>
<a href="https://github.com/Biglup/twdiw-verify/actions/workflows/valgrind.yml"><img src="https://github.com/Biglup/twdiw-verify/actions/workflows/valgrind.yml/badge.svg" alt="Memory Leak Detection"></a>
<a href="MISRA.md"><img src="https://img.shields.io/badge/MISRA-C%3A2012-blue" alt="MISRA C:2012"></a>
<a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache%202.0-green" alt="Apache 2.0"></a>
</p>

---

## 這是什麼

twdiw-verify 負責驗證端必須對數位憑證皮夾所送出資料進行的密碼學檢查：無論是一張已發行的憑證，或是一份由持有人手機簽章、內含一張或多張憑證的憑證出示（presentation）。

- **可攜式 C99**：不使用動態記憶體、不做輸入輸出、不連網路，也不自帶時鐘。
- **六種程式語言綁定**：TypeScript、Python、Rust、Java、Go 與 C#。
- **一套共用測試資料**：[testdata/](testdata/) 的所有案例，每種綁定都必須逐位元組重現。
- **已用數位發展部沙盒**及官方 iPhone 皮夾 App 驗證過。

## 為什麼要做

皮夾公開的驗證端是一組以 PostgreSQL 為後端的 Java 服務，適合部署在伺服器機房，卻不適合門禁讀卡機、服務機台、以 Go 或 Node 撰寫的後端，或只想離線檢查一張憑證的稽核人員。

twdiw-verify 將驗證端的**檢查步驟**獨立成一個小型函式庫，可以嵌入任何地方。傳輸、儲存與決策規則仍由你的應用程式掌握，只需呼叫函式庫來判斷皮夾送來的內容是否真實。

```mermaid
flowchart LR
    I["發行端"] -- "憑證（SD-JWT）" --> W["皮夾 App<br/>iOS / Android"]
    W -- "憑證出示（VP）" --> A["你的應用程式"]
    A -- "文字＋時間" --> L["twdiw-verify"]
    L -- "結果＋已驗證的欄位" --> A
    A -. "查詢" .-> R["信任清單"]
    A -. "下載" .-> S["狀態清單"]
```

函式庫本身從不連網路。信任清單與狀態清單由你的應用程式取得，函式庫只驗證你交給它的內容。詳見 [docs/architecture.md](docs/architecture.md)。

## 工程嚴謹度

本函式庫依照安全關鍵軟體（safety-critical software）的標準開發。

| 作法 | 在本函式庫的意義 |
|------|------------------|
| [MISRA C:2012](https://misra.org.uk/) | `lib/src` 每個原始檔都在 CI 中以 cppcheck 的 MISRA 外掛檢查，零違規；每項偏離均於 [MISRA.md](MISRA.md) 說明理由。 |
| [CBMC](https://www.cprover.org/cbmc/) 有界證明 | 九項模型檢查證明，針對各解碼器與剖析器，在宣告的小範圍內（依證明而定，長度為 6 至 64 個字元或位元組），對每一種輸入都不會越界存取、溢位或產生未定義的位移。不涵蓋更長的輸入、inflate 解壓縮、揭露欄位的檢查，以及整體驗證邏輯。 |
| 經形式化驗證的密碼學 | ES256 與 SHA-256 取自以 F\* 形式化驗證的 [HACL\*](https://github.com/hacl-star/hacl-star)，沒有任何手寫的密碼學程式碼。 |
| [libFuzzer](https://llvm.org/docs/LibFuzzer.html) 模糊測試 | 九個模糊測試目標，每一個都能從空語料庫走到成功路徑。 |
| [AddressSanitizer](https://clang.llvm.org/docs/AddressSanitizer.html) 與 [UBSan](https://clang.llvm.org/docs/UndefinedBehaviorSanitizer.html) | 每次變更都在兩者之下執行完整測試。 |
| [Valgrind](https://valgrind.org/) | 在 CI 中檢查記憶體錯誤與洩漏。 |
| 靜態分析 | cppcheck 與 clang-tidy，警告即視為錯誤。 |
| 測試向量 | ES256 使用 [Wycheproof](https://github.com/C2SP/wycheproof)、RFC 7515 已知答案，以及共用測試資料。 |
| 隱私內建於設計 | 所有綁定的驗證結果在列印、記錄或序列化時，都不會洩漏憑證揭露的內容。 |

各項檢查的細節、範圍與執行方式：[docs/assurance.md](docs/assurance.md)。

## 何時使用

| 情境 | 適用程度 |
|------|----------|
| 以 Node、Python、Go、Rust、Java 或 .NET 撰寫、接收憑證出示的後端 | 適合：使用對應綁定 |
| 門禁讀卡機、服務機台、手持裝置或其他嵌入式設備 | 適合：C99、無動態記憶體、約 6 至 8 KB 堆疊 |
| 在數位發展部驗證端模組旁做第二道獨立檢查 | 適合 |
| 離線稽核或分析憑證 | 適合：使用命令列工具 |
| 希望由他人代為營運整套驗證端 | 請改用數位發展部提供的服務 |

部署模式，以及應用程式仍須自行完成事項的檢查清單：[docs/integration.md](docs/integration.md)。

## 函式庫檢查什麼、哪些交給你

| 由函式庫檢查 | 由你的應用程式負責 |
|--------------|--------------------|
| 發行端簽章（ES256），金鑰取自發行端的 `did:key` | 發行端是否可信（查詢信任清單） |
| 有效期間，時鐘誤差容許值由你決定，最多一天 | 提供目前時間 |
| 每個揭露欄位都對應到發行端已簽章的摘要 | 你的使用情境需要哪些欄位 |
| 持有人綁定：憑證出示由憑證的持有人金鑰簽章；單獨一張憑證只能確認其 `sub` 與 `cnf.jwk` 指向同一把金鑰 | 產生並保存 nonce |
| 每份憑證出示只有一位持有人：每張憑證的 `sub` 相同，並以它作為結果中的持有人；任兩張憑證由發行端簽章的 header 與 payload 不得相同，無論其揭露欄位或簽章編碼為何 | 以持有人金鑰（`holderPublicKey`）而非 `did:key` 文字辨識再次出現的持有人 |
| 憑證出示的 audience 與 nonce | 下載狀態清單及其簽章金鑰 |
| 依你提供的狀態清單檢查撤銷與停用 | 信任狀態清單的金鑰 |
| | 憑證結構描述（schema） |

## 快速開始

### C

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build
cmake --install build --prefix /usr/local
```

```c
#include <twdiw/twdiw.h>

#define MAX_LENGTH 8192U

static char                      text[TWDIW_CREDENTIAL_MAX_TEXT_SIZE(MAX_LENGTH)];
static twdiw_json_token_t        tokens[TWDIW_CREDENTIAL_MAX_TOKENS(MAX_LENGTH)];
static twdiw_sd_jwt_disclosure_t disclosures[TWDIW_CREDENTIAL_MAX_DISCLOSURES(MAX_LENGTH)];

twdiw_error_t
check(const char* credential_text, size_t length, int64_t now)
{
  twdiw_verify_workspace_t workspace  = { 0 };
  twdiw_credential_t       credential = { 0 };

  workspace.text             = text;
  workspace.text_size        = sizeof(text);
  workspace.tokens           = tokens;
  workspace.tokens_size      = sizeof(tokens) / sizeof(tokens[0]);
  workspace.disclosures      = disclosures;
  workspace.disclosures_size = sizeof(disclosures) / sizeof(disclosures[0]);

  return twdiw_credential_verify(credential_text, length, now, NULL, &workspace, &credential);
}
```

函式庫內部不配置任何記憶體：工作區由你提供，結果指向工作區內。

### 命令列

```bash
cmake -S . -B build -DTOOLS_ENABLED=ON && cmake --build build
./build/tools/twdiw-verify-cli credential.txt
./build/tools/twdiw-verify-cli presentation.txt --audience "<client_id>" --nonce "<nonce>"
```

完整說明：[docs/command-line.md](docs/command-line.md)。

## 程式語言綁定

所有綁定都包裝同一個 C 進入點 [`twdiw/simple/simple.h`](lib/include/twdiw/simple/simple.h)，並逐位元組重現[共用測試資料](testdata/)。每種綁定都發布在該語言常用的套件庫：

| 語言 | 安裝 | 如何執行 C 函式庫 | 最低版本 | 說明 |
|------|------|-------------------|----------|------|
| TypeScript / JavaScript | `npm install @biglup/twdiw-verify` | 編譯為 WebAssembly，內嵌於套件中 | Node 20.11 | [bindings/typescript](bindings/typescript/README.md) |
| Python | `pip install twdiw-verify` | 以 cffi 建置的原生擴充模組 | Python 3.10 | [bindings/python](bindings/python/README.md) |
| Rust | `cargo add twdiw-verify` | crate 內含 C 原始碼並自行編譯 | Rust 1.85 | [bindings/rust](bindings/rust/README.md) |
| Java / Kotlin | `io.biglup:twdiw-verify:0.1.0` | JNI，原生函式庫隨 jar 提供 | Java 11 | [bindings/java](bindings/java/README.md) |
| Go | `go get github.com/Biglup/twdiw-verify/bindings/go@latest` | cgo，編譯模組內的 C 原始碼 | Go 1.21 | [bindings/go](bindings/go/README.md) |
| C# / F# | `dotnet add package Biglup.TwdiwVerify` | P/Invoke，原生函式庫隨套件提供 | .NET 8 | [bindings/dotnet](bindings/dotnet/README.md) |

支援平台：

- **TypeScript** 可在任何 Node 20.11 以上版本執行，因為 WebAssembly 與平台無關。
- **Python** 提供 CPython 3.10 至 3.14 的 wheel，涵蓋 x86-64 與 arm64 的 Linux（glibc 2.28 以上）、arm64 與 x86-64 的 macOS（macOS 11 以上），以及 x86-64 的 Windows。其他平台上 pip 會建置原始碼套件，需要 C 編譯器。
- **Java** 與 **.NET** 內含 x86-64 與 arm64 的 Linux（glibc 2.17 以上）、arm64 與 x86-64 的 macOS（macOS 11 以上），以及 x86-64 的 Windows 的原生函式庫，安裝時不需編譯。
- **Rust** 與 **Go** 在建置程式的機器上編譯 C 原始碼，因此需要 C 編譯器，並已在上述五個平台上測試。

以下範例皆驗證一份憑證出示。audience 是驗證端送給皮夾之請求的 `client_id`，nonce 則是該請求的 `nonce`。各綁定的 README 另有驗證憑證與狀態清單的範例（英文）。

<details>
<summary><b>TypeScript</b></summary>

```ts
import { init, verifyPresentation } from "@biglup/twdiw-verify";

await init();
const result = verifyPresentation(presentationText, { audience: clientId, nonce: requestNonce });
const presentation = result.presentation();

if (presentation !== null) {
  console.log(presentation.holder, presentation.credentials);
} else {
  console.log(result.errorName, result.message);
}
```
</details>

<details>
<summary><b>Python</b></summary>

```python
from twdiw_verify import verify_presentation

result = verify_presentation(presentation_text, audience=client_id, nonce=request_nonce)
presentation = result.presentation()

if presentation is not None:
    print(presentation.holder, presentation.credentials)
else:
    print(result.error_name, result.message)
```
</details>

<details>
<summary><b>Rust</b></summary>

```rust
use twdiw_verify::{verify_presentation, PresentationOptions};

let options = PresentationOptions::new().audience(&client_id).nonce(&request_nonce);
let result = verify_presentation(presentation_text, &options)?;

match result.presentation() {
    Some(presentation) => println!("{} {:?}", presentation.holder(), presentation.credentials()),
    None => println!("{} {}", result.error_name(), result.message()),
}
```
</details>

<details>
<summary><b>Java</b></summary>

```xml
<dependency>
  <groupId>io.biglup</groupId>
  <artifactId>twdiw-verify</artifactId>
  <version>0.1.0</version>
</dependency>
```

```java
PresentationOptions options = PresentationOptions.builder().audience(clientId).nonce(requestNonce).build();
PresentationResult result = TwdiwVerify.verifyPresentation(presentationText, options);

result.presentation().ifPresentOrElse(
    presentation -> System.out.println(presentation.holder() + " " + presentation.credentials().size()),
    () -> System.out.println(result.errorName() + " " + result.message()));
```
</details>

<details>
<summary><b>Go</b></summary>

```go
options := &twdiwverify.PresentationOptions{Audience: []byte(clientID), Nonce: []byte(requestNonce)}
result, err := twdiwverify.VerifyPresentation(presentationBytes, options)
if err != nil {
	return err
}

if presentation := result.Presentation(); presentation != nil {
	fmt.Println(presentation.Holder, presentation.Credentials)
} else {
	fmt.Println(result.ErrorName(), result.Message())
}
```
</details>

<details>
<summary><b>C#</b></summary>

```csharp
PresentationOptions options = new() { Audience = clientId, Nonce = requestNonce };
PresentationResult result = TwdiwVerifier.VerifyPresentation(presentationText, options);
Presentation? presentation = result.GetPresentation();

Console.WriteLine(presentation is null
    ? $"{result.ErrorName} {result.Message}"
    : $"{presentation.Holder} {presentation.Credentials.Count}");
```
</details>

新增一種語言：[bindings/ADDING-A-BINDING.md](bindings/ADDING-A-BINDING.md)（英文）。

## 驗證端範例

[examples/](examples/README.md) 提供 Python 與 TypeScript 的小型驗證端服務：顯示 QR Code、接收皮夾送來的憑證出示、以綁定驗證，並將結果存入 SQLite。CI 中以模擬皮夾對兩者執行 22 個端對端情境。

## 實驗性功能：後量子數位簽章

C 函式庫另有一個預設關閉的編譯選項，可驗證發行端使用後量子密碼學演算法 ML-DSA-65（FIPS 204）簽章的憑證，格式依照 RFC 9964：

```bash
cmake -S . -B build -DTWDIW_ML_DSA_ENABLED=ON
```

- **數位憑證皮夾並不發行這種憑證**，其憑證一律以 ES256 簽章。此功能僅以自行產生的測試憑證測試過。
- 這是獨立開發的實驗，與數位發展部沒有隸屬關係，也未獲其認可。
- 只涵蓋發行端簽章。持有人金鑰、憑證出示的簽章與狀態清單仍為 ES256，各程式語言綁定也不含此功能。
- 啟用此選項並不會讓既有的 ES256 憑證變得安全：只要驗證端仍信任發行端的 ES256 識別碼，擁有足夠強大的量子電腦的攻擊者就能偽造該發行端的憑證。
- ML-DSA 的程式碼取自 [mldsa-native](https://github.com/pq-code-package/mldsa-native)，其 C 程式碼的證明範圍不同於 HACL\*：不包含運算結果的正確性。

支援範圍、演算法的選定方式，以及憑證大小、堆疊用量與驗證時間的實測數據：[docs/post-quantum.md](docs/post-quantum.md)（英文）。

## 狀態

| | |
|---|---|
| 版本 | 0.1.0。1.0 之前，API 仍可能變動。 |
| 已測試平台 | x86-64 與 arm64 的 Linux、arm64 與 x86-64 的 macOS，以及 x86-64 的 Windows：CI 在每次變更時於這五個平台建置並測試 C 函式庫與每個原生綁定。編譯器：Linux 為 gcc 與 clang，macOS 為 Apple clang，Windows 為 MSVC 與 MinGW-w64 gcc。 |
| 實際資料驗證 | 2026 年 12 月 16 日：一張沙盒憑證、其狀態清單，以及 iPhone 皮夾 App 的一次憑證出示。 |
| 尚未以實際資料驗證 | 已撤銷的憑證、停用清單、Android App 的憑證出示。 |
| 套件 | 每個版本由發布工作流程自其標籤發布，但 npm 的 0.1.0 為手動發布，沒有來源證明（PyPI 的 0.1.0 有證明）：npm 的 `@biglup/twdiw-verify`、PyPI 與 crates.io 的 `twdiw-verify`、Maven Central 的 `io.biglup:twdiw-verify`、NuGet 的 `Biglup.TwdiwVerify`，以及 Go 模組 `github.com/Biglup/twdiw-verify`，詳見 [RELEASING.md](RELEASING.md)（英文）。各綁定亦可依其 README 自原始碼建置。 |

## 文件

| 文件 | 內容 |
|------|------|
| [docs/architecture.md](docs/architecture.md) | 函式庫如何與皮夾、發行端及你的應用程式搭配，附架構圖 |
| [docs/integration.md](docs/integration.md) | 部署模式、責任分工與整合檢查清單 |
| [docs/assurance.md](docs/assurance.md) | MISRA、證明、模糊測試、記憶體檢查：各自涵蓋的範圍與執行方式 |
| [docs/platform.md](docs/platform.md) | 連結時所需符號、執行緒、堆疊用量與已測試平台 |
| [docs/command-line.md](docs/command-line.md) | `twdiw-verify-cli` 命令列工具 |
| [docs/credential-format.md](docs/credential-format.md) | 憑證、憑證出示與狀態清單的資料格式 |
| [docs/post-quantum.md](docs/post-quantum.md) | 實驗性功能：驗證發行端的 ML-DSA-65 簽章 |
| [docs/testing-with-the-sandbox.md](docs/testing-with-the-sandbox.md) | 以沙盒的實際憑證測試函式庫 |
| API 參考文件 | 執行 `doxygen docs/Doxyfile`，產出位於 `build/docs/html` |

`docs/` 下的補充文件以英文撰寫。

## 參與貢獻

程式碼格式使用 clang-format 15：`CLANG_FORMAT=/usr/bin/clang-format-15 ./scripts/run-clang-format.sh`。以 `git config core.hooksPath .githooks` 啟用 pre-commit 檢查。[docs/assurance.md](docs/assurance.md) 說明 CI 執行的各項檢查及其執行時機。

## 授權

Apache License 2.0，詳見 [LICENSE](LICENSE)。第三方元件及其授權：[THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md)。
