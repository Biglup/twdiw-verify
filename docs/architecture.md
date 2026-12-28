# Architecture

How twdiw-verify fits into the Taiwan Digital Identity Wallet ecosystem, and how its own parts fit together.

## The ecosystem

```mermaid
flowchart TB
    subgraph Ministry["Run by the ministry"]
        REG["Trust registry<br/>issuer and verifier DIDs"]
    end

    subgraph Issuer["Issuer"]
        ISS["Issuer service<br/>signs credentials"]
        SL["Status lists<br/>revocation, suspension"]
        KEYS["Status list key set<br/>(jku)"]
    end

    subgraph Holder["Citizen"]
        W["Wallet app<br/>iOS / Android"]
    end

    subgraph You["Your verifier"]
        APP["Your application<br/>transport, storage, policy"]
        LIB["twdiw-verify<br/>checking step"]
    end

    ISS -- "credential (SD-JWT, ES256)" --> W
    W -- "presentation (VP JWT)" --> APP
    APP -- "text, time, expected audience and nonce" --> LIB
    LIB -- "verdict, issuer, claims, status entries" --> APP
    APP -. "look up issuer DID" .-> REG
    APP -. "download" .-> SL
    APP -. "download" .-> KEYS
```

| Party | Role | Talks to the library? |
|-------|------|-----------------------|
| Issuer | Signs credentials with a key named by its `did:key`, publishes status lists | No |
| Wallet app | Holds credentials, signs presentations with the device key | No |
| Trust registry | Says which issuer DIDs are effective | No: your application looks it up |
| Your application | Shows the request, receives the presentation, decides | Yes: it calls the library |
| twdiw-verify | Checks signatures, binding, disclosures, time, audience, nonce, status bits | Only with your application |

Solid arrows carry signed data. Dotted arrows are network calls your application makes. **The library makes
none.**

## A presentation, end to end

The exchange follows OpenID for Verifiable Presentations as the wallet implements it. See
[credential-format.md](credential-format.md) for every field.

```mermaid
sequenceDiagram
    autonumber
    participant U as Citizen
    participant W as Wallet app
    participant A as Your application
    participant L as twdiw-verify
    participant N as Registry and issuer (network)

    A->>A: Create request: state, nonce
    A-->>U: Show QR code (link with request_uri)
    U->>W: Scan
    W->>A: GET request object
    A-->>W: Signed request (audience, nonce, fields wanted)
    U->>W: Approve, choose what to disclose
    W->>A: POST vp_token, presentation_submission, state
    A->>L: twdiw_presentation_verify(vp, audience, nonce, now)
    L-->>A: Valid, holder, credentials, claims, status entries
    A->>N: Look up issuer DID, download status list and key set
    N-->>A: Registry entry, status list, keys
    A->>L: twdiw_status_list_check(list, key, entry, now)
    L-->>A: Bit set or not set
    A->>A: Decide, store, respond
```

Steps 8 and 12 are the library. Everything else belongs to your application.

## Where the library sits in a verifier

The ministry publishes verifier modules that handle the protocol, the checks and storage together. The library
replaces only the checking part, so it can live in many shapes of application.

```mermaid
flowchart LR
    subgraph Protocol["Protocol and transport (yours)"]
        Q["QR and request object"]
        R["Receive vp_token"]
    end
    subgraph Check["Checking step"]
        V["twdiw-verify"]
    end
    subgraph Policy["Policy and storage (yours)"]
        T["Trust and status decisions"]
        D["Database of your choice"]
    end
    Q --> R --> V --> T --> D
```

| Concern | Ministry verifier modules | With twdiw-verify |
|---------|---------------------------|-------------------|
| Protocol (QR, request, response) | Included | Your code, or a framework you choose |
| Cryptographic checks | Java service | The library, from any of six languages or C |
| Storage | PostgreSQL | Whatever you use, or none |
| Network lookups | Included | Your code, with your caching and timeouts |
| Footprint | JVM and database | A static library; about 6 to 8 KB of stack |

## Inside the library

```mermaid
flowchart TB
    subgraph Bindings["Language bindings"]
        TS["TypeScript"] & PY["Python"] & RS["Rust"] & JV["Java"] & GO["Go"] & CS["C#"]
    end

    SIMPLE["simple.h<br/>text in, JSON out, one buffer"]

    subgraph Core["Verification"]
        VER["verify.h<br/>credential, presentation"]
        STAT["status_list.h<br/>revocation, suspension"]
    end

    subgraph Formats["Formats"]
        SD["SD-JWT"] & JOSE["JWS, JWK"] & DID["did:key"] & JSON["JSON"]
    end

    subgraph Primitives["Primitives"]
        CRY["ES256, SHA-256<br/>(HACL*, verified)"] & ENC["base64url, base64,<br/>base58, GZIP (puff)"]
    end

    Bindings --> SIMPLE --> Core
    Core --> Formats --> Primitives
```

| Layer | Headers | Notes |
|-------|---------|-------|
| Binding interface | `twdiw/simple/simple.h` | Pointers with lengths, fixed-width integers, one JSON result. The only API bindings call. |
| Verification | `twdiw/verify.h`, `twdiw/status/status_list.h` | Typed results that point into your workspace. |
| Formats | `twdiw/sdjwt/`, `twdiw/jose/`, `twdiw/did/`, `twdiw/json/` | Strict parsers, each with a fuzzer; the splitters have CBMC proofs. |
| Primitives | `twdiw/crypto/`, `twdiw/encoding/` | Cryptography from HACL\*; inflate from zlib's puff. Both vendored unmodified. |

The CMake option `TWDIW_ML_DSA_ENABLED`, off by default, adds an experimental check of issuer signatures made with
ML-DSA-65. It adds functions to the JWS, JWK and `did:key` formats and one primitive, `twdiw/crypto/ml_dsa_65.h`,
whose cryptography comes from mldsa-native. The bindings do not have it. See [post-quantum.md](post-quantum.md).

## Design rules

| Rule | Why |
|------|-----|
| No heap allocation | Predictable memory on embedded targets; no allocator failure paths |
| No I/O, no network, no clock | Every input is explicit, so a result can be reproduced and audited |
| Signature before content | Nothing in a token is trusted until its signature verifies |
| Fail closed | Any error leaves the result empty; a failed status check reports the bit as set |
| Strict parsing | Duplicate members, trailing data and malformed encodings are refused |
| Results do not leak | A result prints and serializes as its validity and error only |
