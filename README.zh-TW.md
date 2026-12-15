# twdiw-verify

用來驗證數位憑證皮夾（Taiwan Digital Identity Wallet）憑證的 C 函式庫。

**非官方。** 本函式庫與數位發展部無關，也未經其認可。

[English](README.md)

## 目前狀態

開發初期。本函式庫已可離線驗證憑證與憑證出示（presentation）：簽章、有效期間、持有人綁定、Disclosure，
以及出示內容的 audience 與 nonce。

**本函式庫不檢查發行端是否受信任，也不檢查憑證是否已被撤銷或停用。** 這些檢查需要網路連線。驗證成功時會回傳
發行端識別碼與每張憑證的狀態清單項目，由呼叫端自行查驗。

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
| 憑證狀態（撤銷與停用） | 不檢查。回傳狀態清單項目，由呼叫端查驗。 |
| 發行端信任清單 | 不檢查。回傳發行端識別碼，由呼叫端查詢。 |
| 憑證 Schema | 不檢查。回傳 Schema 識別碼，由呼叫端查驗。 |

## 目標

數位憑證皮夾的官方驗證端是一組 Java 服務。本函式庫希望用可攜的 C99、不配置堆積記憶體的方式提供相同的檢查，
讓嵌入式設備可以驗證憑證，其他程式語言也能透過 binding 使用。

## 建置

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Debug -DTESTING_ENABLED=ON
cmake --build build
ctest --test-dir build
```

測試需要 GoogleTest 與 C++17 編譯器；函式庫本身只需要 C99 編譯器。

## 程式碼的檢查方式

請見[英文版 README](README.md#how-the-code-is-checked)。

## 授權

Apache License 2.0，詳見 [LICENSE](LICENSE)。
