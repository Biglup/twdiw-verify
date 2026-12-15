# twdiw-verify

用來驗證數位憑證皮夾（Taiwan Digital Identity Wallet）憑證的 C 函式庫。

**非官方。** 本函式庫與數位發展部無關，也未經其認可。

[English](README.md)

## 目前狀態

開發初期，目前還不能驗證憑證。

| 元件 | 狀態 |
|------|------|
| Base64url 編碼與解碼 | 完成 |
| Base58 解碼 | 完成 |
| JSON 解析 | 完成 |
| JWS 精簡格式解析與 ES256 驗證、從 JWK 讀取 P-256 金鑰 | 完成 |
| 從 did:key 識別碼讀取 P-256 金鑰 | 完成 |
| SD-JWT 解析 | 完成 |
| 發行端簽章驗證（ES256） | 尚未開始 |
| Disclosure 雜湊值檢查 | 完成 |
| 持有人金鑰綁定 | 尚未開始 |
| 憑證狀態（撤銷）檢查 | 尚未開始 |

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
