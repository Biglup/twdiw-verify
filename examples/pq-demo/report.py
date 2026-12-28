# \file report.py
#
# \author angel.castillo
#
# Copyright 2026 Biglup Labs
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""The report of the demonstration: the same results as plain text and as a page, in two languages.

TEXTS holds every sentence of both languages. The text and the page show the same sentences and the
same results in the same order. The page is one file with no script and nothing to load, and it is
written so that an XML parser reads it too.
"""

from __future__ import annotations

import html
import importlib.util
import unicodedata
from pathlib import Path
from types import ModuleType

from scenarios import Check, Outcome, Results
from verifier import Decision

TEXTS = {
    "en": {
        "title": "A post-quantum issuer signature for a wallet credential",
        "lead": (
            "The issuer signs with ML-DSA-65 instead of ES256. The key in the phone stays P-256.\n"
            "This demonstration shows what works, what it costs, what it protects and what it does not."
        ),
        "notice.title": "Before you read the results",
        "notice": (
            "All people, issuers and data are synthetic.\n"
            "The wallet is simulated. Nothing here was tried with the official app on a phone.\n"
            "This is independent work. It is not affiliated with the ministry that runs the wallet "
            "and not endorsed by it.\n"
            "The issuer, the wallet and the verifier run on one computer and use no network. They hand each other "
            "the texts that would cross it.\n"
            "The verifier checks presentations with the twdiw-verify C library, called the library in this report, "
            "through its command line tool. The credentials are signed with another library, the Python "
            "cryptography package."
        ),
        "summary.expected": "All {} results are the expected ones.",
        "summary.unexpected": "{} of {} results are not the expected ones:",
        "summary.danger": "{} results are marked DANGER: in them an attacker is accepted.",
        "where": "{}, {}, {}",
        "yes": "Yes",
        "no": "No",
        "accepted": "Accepted",
        "refused": "Refused",
        "danger": "DANGER: attacker accepted",
        "unexpected": "NOT AS EXPECTED. Expected: {}",
        "with_reason": "{}: {}",
        "with_result": "{} ({})",
        "reason.TWDIW_ERROR_ELEMENT_NOT_FOUND": "a disclosed claim is not one the issuer signed",
        "reason.TWDIW_ERROR_UNSUPPORTED": "the algorithm in the header does not match the key of the issuer",
        "reason.TWDIW_ERROR_INVALID_SIGNATURE": "a signature is not a valid signature of the key it has to come from",
        "reason.TWDIW_ERROR_NONCE_MISMATCH": "the presentation was made for another request",
        "reason.TWDIW_ERROR_HOLDER_MISMATCH": "the credential belongs to another holder",
        "reason.UNTRUSTED_ISSUER": "the issuer is not on the trust list, although the library found no error",
        "reason.other": "for a reason this report does not explain",
        "column.item": "What was tried",
        "column.size": "Text",
        "column.ES256": "ES256 issuer",
        "column.ML-DSA-65": "ML-DSA-65 issuer",
        "column.both": "Both issuers",
        "column.today": "Today: only the ES256 identifier is trusted",
        "column.transition": "Transition: both identifiers are trusted",
        "column.after": "After: only the ML-DSA-65 identifier is trusted",
        "exchange.title": "1. The same exchange with both issuers",
        "exchange.intro": (
            "A credential goes from the issuer to the wallet, and from the wallet to the verifier.\n"
            "The wallet stores the credential whatever the check of its signature says, as the published app does.\n"
            "The two cases differ only in the algorithm of the issuer."
        ),
        "exchange.note": (
            "The functions of the published app that store and present a credential do not look at the algorithm of "
            "its issuer. Its check of the issuer signature handles P-256 only and cannot accept an ML-DSA-65 "
            "signature until the app learns that algorithm. The Android app runs that check again before it presents "
            "a credential, so the app has to be updated before it can be relied on to present the new one.\n"
            "The trust registry of the ministry would have to list the new identifier too, because the app marks a "
            "credential as invalid when its issuer is not listed.\n"
            "This was read in the source of the app (moda-gov-tw/TWDIW-official-app, commit ec02482). "
            "It was not tried on a phone, and the app in the stores may differ."
        ),
        "exchange.released_check": "The wallet's check, as in the published app, accepts the issuer signature",
        "exchange.updated_check": "The wallet's check, updated for ML-DSA-65, accepts the issuer signature",
        "exchange.presented": "The wallet presents the credential, signed with the P-256 key of the phone",
        "exchange.verified": "The verifier accepts the presentation",
        "exchange.disclosed": "The verifier gets the claims it asked for and no others",
        "sizes.title": "Sizes measured in this run, in bytes",
        "sizes.note": (
            "The link has the same size with both issuers because it carries an address and not a credential.\n"
            "Times are not measured here. docs/post-quantum.md has them."
        ),
        "size.identifier": "Issuer identifier",
        "size.signature": "Issuer signature",
        "size.credential": "Credential",
        "size.presentation": "Presentation",
        "size.form": "Form the wallet sends",
        "size.link": "Link in the QR code",
        "qr.title": "The QR code of the ML-DSA-65 exchange",
        "qr.note": "It holds the link below. The addresses in it are examples and lead nowhere.",
        "both.title": "2. Both credentials in one presentation",
        "both.intro": "During a migration a holder can have credentials of both kinds.",
        "both.note": "One signature of the phone covers both credentials.",
        "both.both": "The wallet presents both credentials together, and both issuers are trusted",
        "attempts.title": "3. Attempts that must fail",
        "attempts.intro": "Each attempt is made against both issuers, and both are trusted. Each one must be refused.",
        "attempts.note": "The name in capital letters is the result of the library.",
        "attempts.changed_claim": "The name in the credential is changed",
        "attempts.relabeled": "The header is changed to name the other algorithm",
        "attempts.other_signature": "The issuer signature is replaced by one of the other algorithm",
        "attempts.replayed": "A presentation made for one request is sent as the answer to another",
        "attempts.stolen": "A stolen credential is presented with another P-256 key",
        "migration.title": "4. What the migration protects",
        "migration.intro": (
            "An issuer identifier contains the public key, so an issuer that changes its algorithm gets a new "
            "identifier. The verifier decides which identifiers are on its trust list.\n"
            "A large quantum computer could compute the P-256 private key of an issuer from its public key. "
            "No quantum computation is simulated: the demonstration hands that private key to the attacker.\n"
            "ML-DSA-65 is designed so that such a computer cannot do the same, so there the attacker gets only "
            "the public key."
        ),
        "migration.note": (
            "Accepting ML-DSA-65 protects nothing while the ES256 identifier is still on the trust list.\n"
            "The protection starts when the ES256 identifier leaves the list. From then on genuine ES256 "
            "credentials are refused too, so their holders need new ones.\n"
            "The trust list here belongs to the simulated verifier. The trust registry of the ministry was not "
            "tested with ML-DSA-65 identifiers."
        ),
        "migration.genuine_es256": "Genuine ES256 credential",
        "migration.genuine_ml_dsa_65": "Genuine ML-DSA-65 credential",
        "migration.forged_es256": "Forged ES256 credential: the attacker was handed the private key of the issuer",
        "migration.forged_ml_dsa_65": (
            "Forged ML-DSA-65 credential: the attacker has only the public key of the issuer and signs with "
            "a key of their own"
        ),
        "limits.title": "5. What the migration does not protect",
        "limits.intro": (
            "The key in the phone is still P-256, and its public key is written in the credential.\n"
            "Here the attacker has the credential and is handed the P-256 private key of the holder."
        ),
        "limits.note": (
            "A post-quantum issuer signature does not stop this attack. The holder key would have to change to a "
            "post-quantum key too.\n"
            "Status lists, which say whether a credential was revoked, are still signed with ES256. "
            "They are not part of this demonstration."
        ),
        "limits.holder_key": "The attacker presents the credential as the holder",
    },
    "zh-TW": {
        "title": "數位憑證皮夾憑證的後量子發行端簽章",
        "lead": (
            "發行端的簽章由 ES256 改為 ML-DSA-65，手機裡的金鑰仍是 P-256。\n"
            "本示範說明哪些環節可行、要付出多少成本、能防範什麼，以及還不能防範什麼。"
        ),
        "notice.title": "閱讀結果之前",
        "notice": (
            "所有人物、發行端與資料均為虛構。\n"
            "皮夾是模擬的，並未在手機上以官方 App 測試。\n"
            "這是獨立開發的成果，與數位發展部沒有隸屬關係，也未獲其認可。\n"
            "發行端、皮夾與驗證端在同一部電腦上執行，不使用網路，彼此直接傳遞原本要經由網路傳送的內容。\n"
            "驗證端透過命令列工具，以 C 函式庫 twdiw-verify（本報告所稱的「函式庫」）檢查憑證出示。"
            "憑證則以另一套函式庫簽章，即 Python 的 cryptography 套件。"
        ),
        "summary.expected": "全部 {} 項結果皆符合預期。",
        "summary.unexpected": "{1} 項結果中有 {0} 項不符合預期：",
        "summary.danger": "其中 {} 項標示為「危險」，代表攻擊者通過了驗證。",
        "where": "{}／{}／{}",
        "yes": "是",
        "no": "否",
        "accepted": "接受",
        "refused": "拒絕",
        "danger": "危險：攻擊者通過驗證",
        "unexpected": "不符合預期。預期結果：{}",
        "with_reason": "{}：{}",
        "with_result": "{}（{}）",
        "reason.TWDIW_ERROR_ELEMENT_NOT_FOUND": "揭露的欄位不在發行端簽章的內容中",
        "reason.TWDIW_ERROR_UNSUPPORTED": "header 標示的演算法與發行端的金鑰不符",
        "reason.TWDIW_ERROR_INVALID_SIGNATURE": "以應有的公鑰驗證，簽章無效",
        "reason.TWDIW_ERROR_NONCE_MISMATCH": "這份憑證出示是為另一次請求製作的",
        "reason.TWDIW_ERROR_HOLDER_MISMATCH": "憑證屬於另一位持有人",
        "reason.UNTRUSTED_ISSUER": "函式庫未發現錯誤，但發行端不在信任清單中",
        "reason.other": "原因不在本報告的說明範圍內",
        "column.item": "測試項目",
        "column.size": "內容",
        "column.ES256": "ES256 發行端",
        "column.ML-DSA-65": "ML-DSA-65 發行端",
        "column.both": "兩種發行端",
        "column.today": "現況：只信任 ES256 識別碼",
        "column.transition": "過渡期：兩個識別碼都信任",
        "column.after": "完成後：只信任 ML-DSA-65 識別碼",
        "exchange.title": "1. 兩種發行端，同一套流程",
        "exchange.intro": (
            "憑證由發行端交給皮夾，再由皮夾出示給驗證端。\n"
            "無論簽章檢查結果為何，皮夾都會儲存憑證，與公開版 App 的作法相同。\n"
            "兩種情況只差在發行端使用的演算法。"
        ),
        "exchange.note": (
            "依公開的原始碼，官方 App 儲存與出示憑證的功能不會檢查發行端使用的演算法；"
            "但檢查發行端簽章的功能只支援 P-256，在 App 支援 ML-DSA-65 之前，新的憑證無法通過這項檢查。"
            "Android 版在出示憑證前會再次檢查發行端簽章，因此必須先更新 App，才能確保新的憑證可以出示。\n"
            "數位發展部的信任清單也必須納入新的識別碼，因為 App 會將清單外發行端的憑證標示為無效。\n"
            "以上是閱讀 App 原始碼（moda-gov-tw/TWDIW-official-app，commit ec02482）所得，"
            "並未在手機上測試，商店上架的版本也可能不同。"
        ),
        "exchange.released_check": "皮夾依公開版 App 的方式檢查，發行端簽章通過",
        "exchange.updated_check": "皮夾更新為支援 ML-DSA-65 後再檢查，發行端簽章通過",
        "exchange.presented": "皮夾出示憑證，並以手機的 P-256 金鑰簽章",
        "exchange.verified": "驗證端接受這份憑證出示",
        "exchange.disclosed": "驗證端只取得它要求的欄位",
        "sizes.title": "本次執行測得的大小（位元組）",
        "sizes.note": (
            "連結只帶有網址，不含憑證，因此兩種發行端的連結大小相同。\n"
            "本示範不測量時間，相關數據請見 docs/post-quantum.md（英文）。"
        ),
        "size.identifier": "發行端識別碼",
        "size.signature": "發行端簽章",
        "size.credential": "憑證",
        "size.presentation": "憑證出示",
        "size.form": "皮夾送出的表單",
        "size.link": "QR Code 中的連結",
        "qr.title": "ML-DSA-65 流程的 QR Code",
        "qr.note": "內容就是下方的連結。其中的網址僅為範例，實際上並不存在。",
        "both.title": "2. 一次出示兩種憑證",
        "both.intro": "在過渡期間，持有人可能同時擁有兩種憑證。",
        "both.note": "手機只需簽章一次，即可涵蓋兩張憑證。",
        "both.both": "皮夾同時出示兩張憑證，且兩個發行端都受信任",
        "attempts.title": "3. 必須失敗的攻擊",
        "attempts.intro": "每種攻擊都對兩種發行端各試一次，且兩者都在信任清單中。每一次都必須被拒絕。",
        "attempts.note": "以大寫英文標示的名稱是函式庫回傳的結果。",
        "attempts.changed_claim": "竄改憑證中的姓名",
        "attempts.relabeled": "將 header 標示的演算法改成另一種",
        "attempts.other_signature": "將發行端簽章換成另一種演算法的簽章",
        "attempts.replayed": "將為某次請求製作的憑證出示，用來回應另一次請求",
        "attempts.stolen": "竊得憑證後，以另一把 P-256 金鑰出示",
        "migration.title": "4. 轉換後能防範什麼",
        "migration.intro": (
            "發行端識別碼內含公鑰，因此發行端更換演算法後，識別碼也會不同。"
            "信任清單要納入哪些識別碼，由驗證端決定。\n"
            "足夠強大的量子電腦可從發行端的公鑰算出 P-256 私鑰。"
            "本示範並未模擬量子運算，而是直接將這把私鑰交給攻擊者。\n"
            "ML-DSA-65 的設計目標就是抵擋這種計算，因此在這種情況下，攻擊者只有公鑰。"
        ),
        "migration.note": (
            "只要 ES256 識別碼仍在信任清單中，即使驗證端已接受 ML-DSA-65，也沒有任何防護效果。\n"
            "將 ES256 識別碼移出清單後，防護才開始生效。此後真正的 ES256 憑證也會被拒絕，"
            "因此持有人必須換發新的憑證。\n"
            "此處的信任清單屬於模擬的驗證端。數位發展部的信任清單並未以 ML-DSA-65 識別碼測試過。"
        ),
        "migration.genuine_es256": "真正的 ES256 憑證",
        "migration.genuine_ml_dsa_65": "真正的 ML-DSA-65 憑證",
        "migration.forged_es256": "偽造的 ES256 憑證：攻擊者已取得發行端的私鑰",
        "migration.forged_ml_dsa_65": "偽造的 ML-DSA-65 憑證：攻擊者只有發行端的公鑰，改用自己的金鑰簽章",
        "limits.title": "5. 轉換後仍無法防範什麼",
        "limits.intro": (
            "手機裡的金鑰仍是 P-256，其公鑰就寫在憑證中。\n"
            "此處假設攻擊者已取得憑證，而本示範直接將持有人的 P-256 私鑰交給攻擊者。"
        ),
        "limits.note": (
            "後量子的發行端簽章擋不住這種攻擊，持有人的金鑰也必須改用後量子金鑰。\n"
            "用來查詢憑證是否已撤銷的狀態清單仍以 ES256 簽章，不在本示範範圍內。"
        ),
        "limits.holder_key": "攻擊者冒用持有人身分出示憑證",
    },
}
"""Every text of the report by language. A line break separates two paragraphs."""

STYLE = """
:root { color-scheme: light dark; --page: #fff; --text: #1b232c; --soft: #55606c; --line: #c5ccd4; --head: #eef1f4;
  --good: #17633a; --bad: #a3150f; --bad-page: #fdeceb; }
* { box-sizing: border-box; }
body { margin: 0; background: var(--page); color: var(--text); font: 1.0625rem/1.6 system-ui, "Noto Sans TC",
  "PingFang TC", "Microsoft JhengHei", "Noto Sans CJK TC", sans-serif; }
main { max-width: 66rem; margin: 0 auto; padding: 2.5rem 1.5rem 4rem; }
h1 { margin: 0 0 1rem; font-size: 2.125rem; line-height: 1.25; text-wrap: balance; }
h2 { margin: 3.5rem 0 0.75rem; font-size: 1.5rem; line-height: 1.3; }
h3 { margin: 2rem 0 0.75rem; font-size: 1.125rem; }
p { max-width: 46rem; margin: 0 0 0.625rem; }
aside { margin: 1.75rem 0; padding: 1rem 1.25rem 0.5rem; border: 1px solid var(--line); background: var(--head); }
aside h2 { margin: 0 0 0.5rem; font-size: 1.0625rem; }
table { width: 100%; margin: 1.25rem 0; border-collapse: collapse; table-layout: fixed; }
th, td { padding: 0.75rem; border: 1px solid var(--line); text-align: left; vertical-align: top;
  overflow-wrap: anywhere; }
thead th { background: var(--head); }
tbody th { font-weight: 400; }
td span, code { display: block; }
.summary { margin: 1.75rem 0; padding: 0.25rem 0 0.25rem 1.25rem; border-left: 0.3rem solid var(--text); }
.summary p { margin: 0.25rem 0; font-size: 1.1875rem; font-weight: 700; }
.failed { border-color: var(--bad); color: var(--bad); }
code { color: var(--soft); font: 0.8125rem/1.5 ui-monospace, Consolas, monospace; overflow-wrap: anywhere; }
.accepted strong { color: var(--good); }
.danger { background: var(--bad-page); box-shadow: inset 0 0 0 2px var(--bad); }
.danger strong, .unexpected { color: var(--bad); }
.unexpected { font-weight: 700; }
.sizes td { font-variant-numeric: tabular-nums; }
figure { display: flex; gap: 1.5rem; align-items: center; margin: 1.25rem 0; }
figure svg { flex: none; width: 15rem; height: 15rem; }
figcaption h3 { margin-top: 0; }
@media screen and (prefers-color-scheme: dark) {
  :root { --page: #12171d; --text: #e6eaee; --soft: #a9b4bf; --line: #3f4a56; --head: #1d252e;
    --good: #7ed3a0; --bad: #ff9d95; --bad-page: #3a1a1a; }
}
@media screen and (max-width: 44rem) {
  h1 { font-size: 1.625rem; }
  main { padding: 1.5rem 1rem 3rem; }
  thead { display: none; }
  table, tbody { display: block; }
  tr { display: flex; flex-wrap: wrap; margin-bottom: 1rem; border: 1px solid var(--line); }
  tbody th { flex: 1 0 100%; border: 0; background: var(--head); font-weight: 700; }
  td { flex: 1 0 40%; margin-left: -1px; border-width: 1px 0 0 1px; }
  td::before { content: attr(data-column); display: block; color: var(--soft); font-size: 0.875rem; }
  figure { display: block; }
}
@media print {
  @page { size: A4; margin: 15mm; }
  :root { font-size: 9pt; }
  main { max-width: none; padding: 0 1px; }
  th, td { padding: 0.4rem 0.6rem; }
  h2 { margin-top: 1.75rem; }
  h2, h3 { break-after: avoid; }
  p:has(~ table) { break-after: avoid; }
  p, table, figure, aside { break-inside: avoid; }
}
"""
"""The style of the page. A danger has a frame and its own words, so it does not depend on color."""

PAGE = """<!DOCTYPE html>
<html lang="{language}">
<head>
<meta charset="utf-8"/>
<meta name="viewport" content="width=device-width, initial-scale=1"/>
<title>{title}</title>
<style>{style}</style>
</head>
<body>
<main>
<h1>{title}</h1>
{lead}
<aside>
<h2>{notice_title}</h2>
{notice}
</aside>
<div class="{summary_class}">
{summary}
</div>
{sections}
</main>
</body>
</html>
"""
"""The page. Everything that is filled in is escaped before."""


def load_qr() -> ModuleType:
    """Loads the QR code encoder of the Python example.

    Returns:
        The encoder as a module.
    """
    path = Path(__file__).resolve().parent.parent / "python" / "qr.py"
    spec = importlib.util.spec_from_file_location("qr", path)

    if spec is None or spec.loader is None:
        raise ImportError("cannot load " + str(path))

    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    return module


qr = load_qr()
"""The QR code encoder."""


def unique(names: list[str]) -> list[str]:
    """Returns the names without repetitions, in the order they first appear.

    Args:
        names: The names.

    Returns:
        The names, each once.
    """
    return list(dict.fromkeys(names))


def verdict_of(check: Check, outcome: Outcome, texts: dict[str, str]) -> str:
    """Says in a word or two whether an attempt succeeded.

    Args:
        check: The attempt.
        outcome: How it ended, or how it has to end.
        texts: The texts of the language.

    Returns:
        The words. An attacker who is accepted is a danger.
    """
    if outcome.is_accepted and check.is_attack:
        return texts["danger"]

    if check.section == "exchange":
        return texts["yes" if outcome.is_accepted else "no"]

    return texts["accepted" if outcome.is_accepted else "refused"]


def reason_of(outcome: Outcome, texts: dict[str, str]) -> str:
    """Explains why the verifier refused a presentation.

    Args:
        outcome: How the attempt ended, or how it has to end.
        texts: The texts of the language.

    Returns:
        The reason, empty when nothing was refused by the verifier.
    """
    if outcome.is_accepted or outcome.decision not in Decision.__members__:
        return ""

    is_from_library = outcome.decision == Decision.INVALID_PRESENTATION.name
    name = outcome.result if is_from_library else outcome.decision

    return texts.get("reason.{}".format(name), texts["reason.other"])


def sentence_of(check: Check, outcome: Outcome, texts: dict[str, str]) -> str:
    """Says how an attempt ended in one line: the verdict, the reason and the result of the library.

    Args:
        check: The attempt.
        outcome: How it ended, or how it has to end.
        texts: The texts of the language.

    Returns:
        The line.
    """
    sentence = verdict_of(check, outcome, texts)
    reason = reason_of(outcome, texts)

    if reason:
        sentence = texts["with_reason"].format(sentence, reason)

    return texts["with_result"].format(sentence, outcome.result) if outcome.result else sentence


def warning_of(check: Check, texts: dict[str, str]) -> str:
    """Says how an attempt had to end when it ended otherwise.

    Args:
        check: The attempt.
        texts: The texts of the language.

    Returns:
        The warning, empty when the attempt ended as expected.
    """
    if check.is_as_expected:
        return ""

    return texts["unexpected"].format(sentence_of(check, check.expected, texts))


def summary_of(checks: list[Check], texts: dict[str, str]) -> list[str]:
    """Says whether every attempt ended as expected and names those that did not.

    Args:
        checks: The attempts.
        texts: The texts of the language.

    Returns:
        The lines of the summary.
    """
    failed = [check for check in checks if not check.is_as_expected]
    dangers = sum(check.is_danger for check in checks)
    lines = [texts["summary.expected"].format(len(checks))]

    if failed:
        lines = [texts["summary.unexpected"].format(len(failed), len(checks))]

    for check in failed:
        names = (check.section + ".title", check.section + "." + check.row, "column." + check.column)
        lines.append(texts["where"].format(*(texts[name] for name in names)))

    return lines + [texts["summary.danger"].format(dangers)]


def pad(text: str, width: int) -> str:
    """Fills a text with spaces up to a width on a terminal, where a Chinese character takes two columns.

    Args:
        text: The text.
        width: The width.

    Returns:
        The text with the spaces after it.
    """
    taken = sum(2 if unicodedata.east_asian_width(character) in "WF" else 1 for character in text)

    return text + " " * (width - taken)


def text_checks(checks: list[Check], texts: dict[str, str]) -> list[str]:
    """Writes the attempts of a section as text, those with the same row together.

    Args:
        checks: The attempts of the section.
        texts: The texts of the language.

    Returns:
        The lines.
    """
    lines = []

    for row in unique([check.row for check in checks]):
        lines += ["", "  " + texts[checks[0].section + "." + row]]

        for check in checks:
            if check.row == row:
                parts = [sentence_of(check, check.observed, texts), check.detail, warning_of(check, texts)]
                lines.append("    " + pad(texts["column." + check.column], 50) + " | ".join(filter(None, parts)))

    return lines


def text_sizes(results: Results, texts: dict[str, str]) -> list[str]:
    """Writes the sizes and the link as text.

    Args:
        results: The results.
        texts: The texts of the language.

    Returns:
        The lines.
    """
    columns = list(next(iter(results.sizes.values())))
    lines = ["", texts["sizes.title"], ""]
    lines.append("  " + pad("", 26) + "".join(pad(texts["column." + column], 20) for column in columns).rstrip())

    for name, sizes in results.sizes.items():
        values = "".join(pad(str(sizes[column]), 20) for column in columns)
        lines.append("  " + pad(texts["size." + name], 26) + values.rstrip())

    return lines + ["", texts["sizes.note"], "", texts["qr.title"], texts["qr.note"], results.link]


def to_text(results: Results, language: str) -> str:
    """Writes the report as plain text.

    Args:
        results: The results.
        language: The language, a key of TEXTS.

    Returns:
        The report.
    """
    texts = TEXTS[language]
    lines = [texts["title"], "", texts["lead"], "", texts["notice.title"], texts["notice"], ""]
    lines += summary_of(results.checks, texts)

    for section in unique([check.section for check in results.checks]):
        checks = [check for check in results.checks if check.section == section]
        lines += ["", "", texts[section + ".title"], "", texts[section + ".intro"]]
        lines += text_checks(checks, texts)
        lines += ["", texts[section + ".note"]]

        if section == "exchange":
            lines += text_sizes(results, texts)

    return "\n".join(lines) + "\n"


def paragraphs(text: str) -> str:
    """Writes a text as paragraphs of the page, one for each line.

    Args:
        text: The text.

    Returns:
        The elements.
    """
    return "\n".join("<p>{}</p>".format(html.escape(line)) for line in text.split("\n"))


def table(name: str, heads: list[str], rows: list[tuple[str, list[str]]]) -> str:
    """Writes a table of the page.

    Args:
        name: The class of the table.
        heads: The heads of the columns, the first of which is over the names of the rows.
        rows: The name of each row with its cells, which are elements already.

    Returns:
        The element.
    """
    head = "".join('<th scope="col">{}</th>'.format(html.escape(text)) for text in heads)
    body = "\n".join(
        '<tr><th scope="row">{}</th>{}</tr>'.format(html.escape(title), "".join(cells)) for title, cells in rows
    )

    return '<table class="{}">\n<thead><tr>{}</tr></thead>\n<tbody>\n{}\n</tbody>\n</table>'.format(name, head, body)


def cell(check: Check, texts: dict[str, str]) -> str:
    """Writes how an attempt ended as a cell of the page.

    Args:
        check: The attempt.
        texts: The texts of the language.

    Returns:
        The element.
    """
    kind = "danger" if check.is_danger else "accepted" if check.observed.is_accepted else "refused"
    content = "<strong>{}</strong>".format(html.escape(verdict_of(check, check.observed, texts)))
    reason = reason_of(check.observed, texts)

    if reason:
        content = texts["with_reason"].format(content, html.escape(reason))

    if check.detail:
        content += "<span>{}</span>".format(html.escape(check.detail))

    if check.observed.result:
        content += "<code>{}</code>".format(html.escape(check.observed.result).replace("_", "_<wbr/>"))

    if not check.is_as_expected:
        content += '<span class="unexpected">{}</span>'.format(html.escape(warning_of(check, texts)))

    return '<td class="{}" data-column="{}">{}</td>'.format(
        kind, html.escape(texts["column." + check.column]), content
    )


def page_checks(checks: list[Check], texts: dict[str, str]) -> str:
    """Writes the attempts of a section as a table of the page.

    Args:
        checks: The attempts of the section.
        texts: The texts of the language.

    Returns:
        The element.
    """
    columns = unique([check.column for check in checks])
    heads = [texts["column.item"]] + [texts["column." + column] for column in columns]
    rows = [
        (texts[checks[0].section + "." + row], [cell(check, texts) for check in checks if check.row == row])
        for row in unique([check.row for check in checks])
    ]

    return table("checks", heads, rows)


def page_sizes(results: Results, texts: dict[str, str]) -> str:
    """Writes the sizes, the QR code and the link for the page.

    Args:
        results: The results.
        texts: The texts of the language.

    Returns:
        The elements.
    """
    columns = {column: texts["column." + column] for column in next(iter(results.sizes.values()))}
    element = '<td data-column="{}">{}</td>'
    rows = [
        (
            texts["size." + name],
            [element.format(html.escape(title), sizes[column]) for column, title in columns.items()],
        )
        for name, sizes in results.sizes.items()
    ]

    return "\n".join(
        [
            "<h3>{}</h3>".format(html.escape(texts["sizes.title"])),
            table("sizes", [texts["column.size"], *columns.values()], rows),
            paragraphs(texts["sizes.note"]),
            "<figure>",
            qr.to_svg(qr.encode(results.link)),
            "<figcaption><h3>{}</h3>".format(html.escape(texts["qr.title"])),
            paragraphs(texts["qr.note"]),
            "<code>{}</code></figcaption>".format(html.escape(results.link)),
            "</figure>",
        ]
    )


def to_page(results: Results, language: str) -> str:
    """Writes the report as a page.

    Args:
        results: The results.
        language: The language, a key of TEXTS.

    Returns:
        The page.
    """
    texts = TEXTS[language]
    is_as_expected = all(check.is_as_expected for check in results.checks)
    sections = []

    for section in unique([check.section for check in results.checks]):
        checks = [check for check in results.checks if check.section == section]
        sections += ["<section>", "<h2>{}</h2>".format(html.escape(texts[section + ".title"]))]
        sections += [paragraphs(texts[section + ".intro"]), page_checks(checks, texts)]
        sections += [paragraphs(texts[section + ".note"])]
        sections += [page_sizes(results, texts)] if section == "exchange" else []
        sections += ["</section>"]

    return PAGE.format(
        language=language,
        title=html.escape(texts["title"]),
        style=STYLE,
        lead=paragraphs(texts["lead"]),
        notice_title=html.escape(texts["notice.title"]),
        notice=paragraphs(texts["notice"]),
        summary_class="summary" if is_as_expected else "summary failed",
        summary=paragraphs("\n".join(summary_of(results.checks, texts))),
        sections="\n".join(sections),
    )
