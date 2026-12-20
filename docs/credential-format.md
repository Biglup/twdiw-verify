# Credential and presentation wire format

This document describes what the Taiwan Digital Identity Wallet issuer, wallet and verifier put on the wire,
and the checks the ministry's verifier applies. It is the reference that the verification code in this
library follows.

It describes the format only. It is not a specification published by the Ministry of Digital Affairs; it was
derived by reading the ministry's open source code.

## How to read this document

Every statement carries one of three marks:

- `(source: ...)` means the statement was read directly from the ministry's code. The mark names the file and
  the function, constant or field that shows it.
- `(inferred)` means the statement is not visible in the ministry's code. It follows from the documented
  behavior of a third-party library the code calls, from a public standard, or from arithmetic on values that
  are in the code.
- `(observed: sandbox, December 16, 2026)` means the statement was seen on that day in a credential issued by
  the ministry's sandbox, or in an answer of a sandbox service. It says what one run showed and nothing about
  other credential types, other settings or the production services. These statements are collected in
  [Observed in the sandbox](#observed-in-the-sandbox).

File names are relative to the root of the ministry repository `moda-gov-tw/TWDIW-official-app` at commit
`d5bf80e8b4d2d68ebc0de966820452da1f895a7f`. Long directory names are abbreviated:

| Prefix | Directory | Role |
|--------|-----------|------|
| `VC/` | `core-system/twdiw-vc-handler/src/main/java/gov/moda/dw/issuer/vc/` | Issuer service that builds and signs credentials and status lists |
| `OIDVCI/` | `core-system/twdiw-oid4vci-handler/src/main/java/gov/moda/dw/issuer/oidvci/` | Issuer front end for the OpenID4VCI exchange with the wallet |
| `VP/` | `core-system/twdiw-vp-handler/src/main/java/gov/moda/dw/verifier/vc/` | Verifier service that validates presentations and credentials |
| `OIDVP/` | `core-system/twdiw-oid4vp-handler/src/main/java/gov/moda/dw/verifier/oidvp/` | Verifier front end for the OpenID4VP exchange with the wallet |
| `SDK/` | `APP/APPSDK/lib/` | Dart SDK used by the wallet application |
| `ANDROID/` | `APP/APPSDK/moda-digitalwallet-holder-androidapp-token-sdk/app/src/main/java/com/moda/pkcsnfckit/` | Android key and signing layer under the SDK |
| `IOS/` | `APP/APPSDK/moda-digitalwallet-holder-iosapp-token-sdk/moda-digitalwallet-holder-sdk/` | iOS key and signing layer under the SDK |

The issuer and verifier services delegate JWT, credential and selective disclosure encoding to these
libraries: `com.authlete:sd-jwt` 1.4, `com.danubetech:verifiable-credentials-java` 1.7.0 and
`com.nimbusds:nimbus-jose-jwt` 10.0.2 (source: `core-system/twdiw-vc-handler/pom.xml` `sd-jwt.version`
`verifiable-credentials-java.version` `nimbus-jose-jwt.version`). Their sources are not part of the ministry
repository, so anything they decide is marked as inferred.

## Overview

| Item | Value |
|------|-------|
| Credential container | SD-JWT in compact form: a signed JWT followed by `~` separated disclosures (source: `VC/task/CredentialSignTask.java` `SDJWT`) |
| Credential data model | A W3C Verifiable Credential carried in the `vc` claim of the JWT payload (source: `VC/task/CredentialSignTask.java` `ToJwtConverter`; `VP/vo/Definition.java` `JWT_PAYLOAD_FIELD_VC`) |
| Signature algorithm | ES256 only, for credentials, status lists and presentations (source: `VC/task/CredentialSignTask.java` `signJwt`; `VC/task/StatusListSignTask.java` `signJwt`; `SDK/openid_vc_vp.dart` `generateVPKx`) |
| Issuer and holder identifiers | `did:key` with the public key embedded as JWK text (source: `VP/util/DidUtils.java` `extractIssuerPublicKey`; `SDK/did_key_gen.dart` `generateDidFromJwk`) |
| Presentation container | A plain signed JWT with a `vp` claim that lists SD-JWT credentials (source: `SDK/openid_vc_vp.dart` `generateVPKx`) |
| Holder binding | The credential carries the holder key in `cnf.jwk`; the presentation JWT is signed with that key (source: `VP/service/vp/PresentationServiceAsync.java` `validateVP`) |
| Revocation | StatusList2021 bit strings. The issuer source gives each credential two entries, one for revocation and one for suspension (source: `VC/task/CredentialPrepareTask.java` `prepare`). The sandbox credential that was examined carried one entry, for revocation (observed: sandbox, December 16, 2026). |
| Trust registry | An HTTP lookup of the issuer DID that returns a numeric status (source: `VP/service/ResourceLoadService.java` `callFrontendToQueryDid`) |

## Credential as issued

### Serialization

The issuer returns one string:

```
<header>.<payload>.<signature>~<disclosure 1>~<disclosure 2>~...~<disclosure n>
```

- The first part is a JWS in compact serialization. The disclosures are appended with the SD-JWT library
  (source: `VC/task/CredentialSignTask.java` `start`).
- Readers split the string at `.` into three parts and then split the third part at `~`. The first piece is
  the signature and the remaining non-empty pieces are disclosures (source: `SDK/utils/utils.dart`
  `sdJwtDecode`).
- twdiw-verify accepts a credential with no `~` at all and a last disclosure without a trailing `~`. RFC 9901
  section 4 requires every disclosure to be followed by `~`, so this is a deliberate deviation (source:
  `sd_jwt.c` in this repository; inferred from RFC 9901).
- The reason to accept no `~` at all is that the issuer's lookup of a credential by nonce returns the JWS
  alone (source: `VC/service/CredentialService.java` `queryByNonce`; observed in the lookup call below).
- The wallet readers skip empty pieces, so they accept both forms (source: `SDK/utils/utils.dart`
  `sdJwtDecode`). Whether a real credential ends its last disclosure without `~` stays open (inferred; see
  the open points at the end).
- A last piece that is a key binding JWT is refused as unsupported, not read as a disclosure (source:
  `check_piece` in `sd_jwt.c` in this repository).
- The signature covers the ASCII bytes of `<header>.<payload>` and nothing after the first `~` (source:
  `SDK/openid_vc_vp.dart` `verifyVC`; `SDK/utils/utils.dart` `verifyJwt`).
- The signature value is the base64url encoding, without padding, of the 32 byte `r` followed by the 32 byte
  `s` (source: `ANDROID/JWSCreator.kt` `createJWS`; `SDK/utils/utils.dart` `verifySignature`).
- Whether the issued string ends with a trailing `~` after the last disclosure is decided by the SD-JWT
  library (inferred). Readers skip empty pieces, so both forms are accepted (source: `SDK/utils/utils.dart`
  `sdJwtEncode`).
- The issuer keeps a copy of each credential without its disclosures: it stores the first part only, the JWS
  (source: `VC/service/CredentialService.java` `generate`). The issuer's lookup of a credential by nonce
  answers `{"credential": "<stored text>"}`, so it returns the JWS and no disclosure (source:
  `VC/service/CredentialService.java` `queryByNonce`; `VC/web/rest/CredentialResource.java` `queryByNonce`).

### JOSE header

| Field | Value | Reference |
|-------|-------|-----------|
| `alg` | `ES256` | (source: `VC/task/CredentialSignTask.java` `signJwt`) |
| `typ` | `vc+sd-jwt` | (source: `VC/vo/Definition.java` `JWT_HEADER_TYPE_VC_PLUS_SD_JWT`) |
| `kid` | The key id of the issuer signing key. The issuer service creates that key with the id `key-1`. | (source: `VC/task/CredentialSignTask.java` `getKeyID`; `VC/service/IssuerDidService.java` `register`) |
| `jku` | URL of the issuer's public key endpoint, `<base path>api/keys` | (source: `VC/task/CredentialSignTask.java` `jwkURL`; `VC/vo/Uris.java` `generatePublicKeysUri`) |

The header has no `jwk` and no `x5c` field (source: `VC/task/CredentialSignTask.java` `signJwt`).

### Payload claims

| Claim | Type | Content | Reference |
|-------|------|---------|-----------|
| `iss` | string | Issuer DID | (source: `VC/task/CredentialPrepareTask.java` `issuer`; `VP/service/vp/PresentationServiceAsync.java` `validateVC`) |
| `sub` | string | Holder DID, the same value the wallet sent when it requested the credential | (source: `VC/task/CredentialPrepareTask.java` `holderDid`; `SDK/openid_vc_vp.dart` `verifyVC`) |
| `jti` | string | Credential id, the URL `<base path>api/credential/<UUID>` | (source: `VC/vo/Uris.java` `generateCredentialId`; `VC/service/CredentialService.java` `generate`) |
| `nbf` | number | Issuance time | (source: `VC/task/CredentialPrepareTask.java` `issuanceDate`; `VP/util/VcFromJwtConverter.java` `getNotBeforeTime`) |
| `exp` | number | Expiration time | (source: `VC/task/CredentialPrepareTask.java` `expirationDate`; `VP/util/VcFromJwtConverter.java` `getExpirationTime`) |
| `nonce` | string | Eight random characters from `0-9A-Z`, generated by the issuer | (source: `VC/task/CredentialSignTask.java` `JWT_PAYLOAD_FIELD_NONCE`; `VC/util/RandUtils.java` `CHARACTERS`) |
| `cnf` | object | `{"jwk": <holder public key>}`. The JWK is the JSON object decoded from the holder DID. | (source: `VC/task/CredentialSignTask.java` `cnfClaim`; `VC/service/CredentialService.java` `didToJWK`) |
| `vc` | object | The Verifiable Credential, described below | (source: `VP/task/CredentialValidateTask.java` `JWT_PAYLOAD_FIELD_VC`) |

The mapping between the credential and the registered claims is done by the credential library: the
credential `id` becomes `jti`, `credentialSubject.id` becomes `sub`, `issuer` becomes `iss`, `issuanceDate`
becomes `nbf` and `expirationDate` becomes `exp`. The verifier restores those fields from the registered
claims when they are absent from `vc` (source: `VP/util/VcFromJwtConverter.java`
`fromJwtVerifiableCredential`). That the library removes them from `vc` when it builds the JWT, and that it
adds no `iat` claim, is the library's documented behavior (inferred).

There is no `vct` claim and no top level `_sd` or `_sd_alg` claim (source: `VC/task/CredentialSignTask.java`
`start`; `VC/task/CredentialPrepareTask.java` `prepareSd`).

### The `vc` claim

| Member | Content | Reference |
|--------|---------|-----------|
| `@context` | `["https://www.w3.org/2018/credentials/v1"]`. The issuer adds no further context. | (source: `VC/task/CredentialPrepareTask.java` `prepare`) (inferred for the default value, which the credential library supplies) |
| `type` | `["VerifiableCredential", "<credential type>"]`. The verifier requires at least two entries, one of them `VerifiableCredential`. | (source: `VC/task/CredentialPrepareTask.java` `getCredentialType`; `VP/task/CredentialValidateTask.java` `DEFAULT_VERIFIABLE_CREDENTIAL_TYPE`) |
| `credentialSubject` | Object holding the selective disclosure digests, see below | (source: `VC/task/CredentialPrepareTask.java` `prepareSd`) |
| `credentialStatus` | Status entries, see below. The issuer source builds an array of two. | (source: `VC/task/CredentialPrepareTask.java` `statusLists`) |
| `credentialSchema` | `{"id": "<schema URL>", "type": "JsonSchema"}` | (source: `VC/task/CredentialPrepareTask.java` `credentialSchema`; `VC/vo/Definition.java` `DEFAULT_JSON_SCHEMA_TYPE`) |

Each `credentialStatus` entry has these members (source: `VC/task/CredentialPrepareTask.java` `prepare`):

| Member | Content |
|--------|---------|
| `id` | `<statusListCredential>#<statusListIndex>` |
| `type` | `StatusList2021Entry` (inferred, set by the credential library class `StatusList2021Entry`) |
| `statusPurpose` | `revocation` or `suspension` |
| `statusListIndex` | The index as a decimal string |
| `statusListCredential` | URL of the status list, `<base path>api/status-list/<credential type>/<group>` where the group is `r<n>` for revocation and `s<n>` for suspension |

The group name and URL layout come from the issuer (source: `VC/vo/Uris.java` `generateStatusListId`;
`VC/vo/Definition.java` `StatusListType`). The index is between 0 and 131071 because each list holds
`16 * 1024 * 8` entries (source: `VC/service/CredentialService.java` `calculateFromTicketNumber`).

How many entries a credential carries is stated separately for the source code and for the sandbox, because
the two differ:

- In the issuer source at the commit named above, a newly issued credential always gets an array of two
  entries: the first with the purpose `revocation`, the second with the purpose `suspension`, both with the
  same index. The code has no branch that leaves the second entry out (source:
  `VC/task/CredentialPrepareTask.java` `prepare`; `VC/service/CredentialService.java` `generate`).
- The sandbox credential that was examined held one entry, of type `StatusList2021Entry`, with the purpose
  `revocation` and no suspension entry. `credentialStatus` was a single JSON object, not an array, with the
  members `id`, `type`, `statusPurpose`, `statusListIndex` and `statusListCredential` (observed: sandbox,
  December 16, 2026).
- Why the two differ is not known. Whether a suspension entry appears for other credential types or other
  settings of the sandbox, or in production, is not known either. See the open questions.

A reader should therefore not require two entries, and should not assume that a credential without a
suspension entry was reissued.

A credential that was reissued when the holder moved to a new device carries `credentialStatus` as a single
object with the revocation entry only, not as an array (source: `VC/task/CredentialTransferPrepareTask.java`
`prepare`). Readers accept both shapes (source: `VP/task/CredentialValidateTask.java` `extractStatusList`;
`SDK/openid_vc_vp.dart` `verifyVC`).

### Selective disclosure

- Only the holder's data is made selectively disclosable. The issuer passes the map of holder data to the
  SD-JWT encoder and uses the result as the claims of `credentialSubject` (source:
  `VC/task/CredentialPrepareTask.java` `prepareSd`).
- The `_sd` array and the `_sd_alg` string are therefore members of `vc.credentialSubject`. They are not at
  the top level of the payload (source: `VC/task/CredentialPrepareTask.java` `setHashAlgorithmIncluded`;
  `SDK/utils/utils.dart` `sdJwtDecode`; `VP/util/CredentialUtils.java` `reconstructVc`).
- No decoy digests are added (source: `VC/task/CredentialPrepareTask.java` `setDecoyMagnification`).
- `_sd_alg` is `sha-256`, the encoder's default (inferred).
- A disclosure for an object member is the base64url encoding, without padding, of the UTF-8 JSON array
  `["<salt>", "<claim name>", <claim value>]` (source: `SDK/utils/utils.dart` `sdJwtEncode`) (inferred for
  the salt, which the library generates as 16 random bytes in base64url, and for the exact JSON spacing).
- The digest of a disclosure is SHA-256 over the ASCII bytes of the base64url disclosure string as
  transmitted, encoded as base64url without padding (source: `SDK/utils/utils.dart` `sdJwtDecode`)
  (inferred for the padding and alphabet, which follow the SD-JWT specification; the wallet compares after
  normalizing both).
- The wallet also understands a disclosure with two elements, `["<salt>", <value>]`, for an array element
  whose placeholder in the payload is `{"...": "<digest>"}` (source: `SDK/utils/utils.dart` `sdJwtDecode`).
- The wallet treats disclosure contents as strings (source: `SDK/utils/utils.dart` `sdJwtDecode`).
- The verifier rebuilds the subject by handing `vc.credentialSubject` and the received disclosures to the
  SD-JWT decoder and replaces `credentialSubject` with the result (source: `VP/util/CredentialUtils.java`
  `reconstructVc`).

### Time claims

- `nbf` and `exp` are JSON numbers in seconds since the Unix epoch (source: `SDK/openid_vc_vp.dart`
  `verifyVC`).
- The issuer computes both from local date and time values converted with the system default time zone
  (source: `VC/util/DateUtils.java` `toDate`).
- When the issuing organization supplies explicit dates they are given as `yyyyMMdd`. Issuance then starts at
  00:00:00 and expiration ends at 23:59:59 of the given day, local time. Otherwise issuance is the current
  time and expiration is issuance plus the validity period of the credential type (source:
  `VC/service/CredentialService.java` `generate`).

### Endpoints that publish issuer material

| Path under the issuer base path | Response | Reference |
|--------------------------------|----------|-----------|
| `api/keys` | JSON `{"keys": [<issuer public JWK>, <status list public JWK>]}` | (source: `VC/service/PublicInfoService.java` `getPublicKeys`; `VC/service/dto/PublicKeyResponseDTO.java` `keys`) |
| `api/status-list/{credentialType}/{groupName}` | JSON `{"statusList": "<status list JWT>"}` | (source: `VC/web/rest/PublicInfoResource.java` `status-list`; `VC/service/dto/StatusListResponseDTO.java` `statusList`) |
| `api/schema/{schemaName}` | The JSON Schema text | (source: `VC/service/PublicInfoService.java` `getSchema`) |

## Identifiers

### did:key construction

A DID is built from the text of a JWK:

1. Take the JWK as a JSON string and encode it as UTF-8 (source: `SDK/did_key_gen.dart`
   `generateDidFromJwk`).
2. Prepend the three bytes `0xD1 0xD6 0x03` (source: `SDK/did_key_gen.dart` `hexPrefix`).
3. Encode the result in base58 with the Bitcoin alphabet
   `123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz` (source: `SDK/did_key_gen.dart`
   `base58Alphabet`).
4. Prepend `z`, the multibase prefix for that base58 alphabet, and then `did:key:` (source:
   `SDK/did_key_gen.dart` `generateDID`).

The three prefix bytes are the unsigned varint encoding of `0xeb51`, the multicodec code registered as
`jwk_jcs-pub` (inferred).

The identifier is an encoding of the JWK text, not a digest of it: the UTF-8 bytes of the string are
prefixed with the multicodec bytes and encoded in base58, and nothing is hashed. The function does not parse,
re-serialize or canonicalize the string it receives (source: `SDK/did_key_gen.dart` `generateDidFromJwk`). It
embeds whatever string its caller passes, and `generateDID` passes its `publicKeyJwk` argument unchanged
(source: `SDK/did_key_gen.dart` `generateDID`). That this string is the JWK text exactly as the key layer
produced it is not visible in the SDK (inferred). The wallet key layers produce an object with exactly the
members `kty` = `EC`, `crv` = `P-256`, `x` and `y`, with base64url coordinates without padding (source:
`ANDROID/JWSCreator.kt` `publicKeyToJwk`; `IOS/Utilities/JWSCreator.swift` `publicKeyToJWK`). The member order
inside the text is whatever each platform's JSON serializer emits (inferred).

On iOS each coordinate is exactly 32 bytes (source: `IOS/Utilities/JWSCreator.swift` `publicKeyToJWK`). On
Android each coordinate is the two's complement byte array of the big integer, which is 33 bytes with a
leading zero when the top bit is set and shorter than 32 bytes when the value has leading zero bytes
(source: `ANDROID/JWSCreator.kt` `publicKeyToJwk`) (inferred for the lengths, which follow from
`BigInteger.toByteArray`).

### Holder DID

The wallet builds its own DID from its device key and keeps a DID document of the form below (source:
`SDK/did_key_gen.dart` `generateDID`):

```json
{
  "@context": ["https://www.w3.org/ns/did/v1", "https://w3id.org/security/suites/jws-2020/v1"],
  "id": "did:key:z...",
  "verificationMethod": [
    {
      "id": "did:key:z...#z...",
      "type": "JsonWebKey2020",
      "controller": "did:key:z...",
      "publicKeyJwk": { "kty": "EC", "crv": "P-256", "x": "...", "y": "..." }
    }
  ]
}
```

During issuance the wallet sends a proof JWT whose header `kid` is its DID (source: `SDK/openid_vc_vp.dart`
`applyVCKx`). The issuer front end decodes the key from that DID, verifies the proof with it and forwards the
`kid` value as `holderDid` (source: `OIDVCI/web/rest/CredentialIssuer.java` `GetCredential`). The issuer then
decodes the DID again and places the resulting JWK in `cnf.jwk` (source: `VC/service/CredentialService.java`
`didToJWK`).

### Issuer DID

The issuer service generates a P-256 key with the key id `key-1`, sends the public JWK to the registry
service and stores the `id` of the DID document that comes back as its DID (source:
`VC/service/IssuerDidService.java` `register` `extractIdentifierFromDidDocument`). The code that turns the
issuer JWK into the DID runs in the registry service and is not in the ministry repository. Verifiers decode
issuer DIDs with the same three byte prefix and JWK text layout as holder DIDs (source:
`VP/util/DidUtils.java` `extractIssuerPublicKey`).

### Getting the P-256 key from a DID

1. Split the DID at `:`. There must be exactly three parts and the third must start with `z` (source:
   `VP/util/DidUtils.java` `extractIssuerPublicKey`).
2. Base58 decode the rest of the third part (source: `VP/util/DidUtils.java` `Base58`).
3. Check that the first three bytes are `0xD1 0xD6 0x03` and drop them (source: `VP/util/DidUtils.java`
   `prefix`).
4. Read the remaining bytes as UTF-8 and parse them as a JSON object. That object is the JWK (source:
   `VP/util/DidUtils.java` `jsToMap`).
5. Build the EC public key from `crv`, `x` and `y` of the JWK (source: `VP/task/CredentialValidateTask.java`
   `validateJwtProof`).

The same steps appear in the issuer (source: `VC/service/CredentialService.java` `didToJWK`) and in the
verifier front end (source: `OIDVP/util/DIDUtils.java` `extractPublicKeyFromDID`).

## Presentation

### Structure

The wallet sends one JWT in JWS compact serialization, signed by the holder's device key (source:
`SDK/openid_vc_vp.dart` `generateVPKx`).

Header:

| Field | Value | Reference |
|-------|-------|-----------|
| `typ` | `JWT` | (source: `SDK/openid_vc_vp.dart` `generateVPKx`) |
| `alg` | `ES256` | (source: `SDK/openid_vc_vp.dart` `generateVPKx`) |
| `jwk` | The holder public key, copied from `verificationMethod[0].publicKeyJwk` of the wallet's DID document | (source: `SDK/openid_vc_vp.dart` `generateVPKx`) |

Payload:

| Claim | Content | Reference |
|-------|---------|-----------|
| `iss` | Holder DID | (source: `SDK/openid_vc_vp.dart` `generateVPKx`) |
| `sub` | Holder DID | (source: `SDK/openid_vc_vp.dart` `generateVPKx`) |
| `aud` | The `client_id` of the verifier's request object | (source: `SDK/openid_vc_vp.dart` `generateVPKx`) |
| `nonce` | The `nonce` of the verifier's request object | (source: `SDK/openid_vc_vp.dart` `generateVPKx`) |
| `nbf` | Current time in seconds | (source: `SDK/openid_vc_vp.dart` `generateVPKx`) |
| `exp` | Current time plus 30 days, in seconds | (source: `SDK/openid_vc_vp.dart` `generateVPKx`) |
| `jti` | `https://digitalwallet.moda:8443/vp/api/presentation/<UUID v4>` | (source: `SDK/openid_vc_vp.dart` `generateVPKx`) |
| `vp` | Object with `context`, `type` and `verifiableCredential` | (source: `SDK/openid_vc_vp.dart` `generateVPKx`) |

Members of `vp`:

| Member | Content | Reference |
|--------|---------|-----------|
| `context` | `["https://www.w3.org/2018/credentials/v1"]`. The member name has no `@`. | (source: `SDK/openid_vc_vp.dart` `generateVPKx`) |
| `type` | `["VerifiablePresentation"]` | (source: `SDK/openid_vc_vp.dart` `generateVPKx`) |
| `verifiableCredential` | Array of strings. Each string is one credential in SD-JWT compact form. | (source: `SDK/openid_vc_vp.dart` `generateVPKx`; `VP/task/PresentationValidateTask.java` `VP_FIELD_VC`) |

### Presentation for NFC transfer

The SDK has a second producer of presentations, used to hand a credential over NFC (source:
`SDK/openid_vc_vp.dart` `generateVPNFC`; `SDK/message_handler.dart` `generateVPNFC`). It takes the wallet's
DID document and one credential string, with no verifier request object. The header and the layout of `vp`
are the same as above (source: `SDK/openid_vc_vp.dart` `generateVPNFC`). The differences are:

| Item | Content | Reference |
|------|---------|-----------|
| `aud` | Holder DID, the same value as `iss` and `sub` | (source: `SDK/openid_vc_vp.dart` `generateVPNFC`) |
| `nonce` | A random UUID v4 generated by the wallet | (source: `SDK/openid_vc_vp.dart` `generateVPNFC`) |
| `verifiableCredential` | Array with exactly one string: the credential as it was passed in. It does not go through `sdJwtEncode`, so no disclosure is removed. | (source: `SDK/openid_vc_vp.dart` `generateVPNFC`) |

`nbf`, `exp` and `jti` are built as in `generateVPKx`, and the JWT is signed through the same platform `sign`
call (source: `SDK/openid_vc_vp.dart` `generateVPNFC`). No descriptor map is produced (source:
`SDK/openid_vc_vp.dart` `generateVPNFC`).

### Credentials inside a presentation

In a presentation built by `generateVPKx`, for each credential the wallet keeps the issuer JWT unchanged,
keeps only the disclosures whose claim name was selected, and ends the string with `~` (source:
`SDK/openid_vc_vp.dart` `generateVPKx`; `SDK/utils/utils.dart` `sdJwtEncode`):

```
<header>.<payload>.<signature>~<selected disclosure 1>~...~<selected disclosure k>~
```

Nothing follows the final `~`. The wallet does not append a key binding JWT to the SD-JWT (source:
`SDK/utils/utils.dart` `sdJwtEncode`).

### Holder binding

The link between presentation and credential is made by the outer JWT, not by the SD-JWT:

- The credential names the holder twice: `sub` is the holder DID and `cnf.jwk` is the holder key (source:
  `VC/task/CredentialSignTask.java` `start`).
- The verifier requires the key decoded from `sub` and `cnf.jwk` to have equal required JWK parameters
  (source: `VP/task/CredentialValidateTask.java` `validateCnfAndSub`).
- All credentials in one presentation must carry the same `cnf.jwk` and the same `sub` (source:
  `VP/service/vp/PresentationServiceAsync.java` `validateVP` `getSub`).
- The presentation signature is verified with that `cnf.jwk`. The `jwk` header of the presentation is not
  read (source: `VP/task/PresentationValidateTask.java` `validateJwtProof`).

### Transport

The wallet posts the presentation to the `response_uri` of the request object as a form with the fields
`state`, `vp_token`, `presentation_submission` and optionally `custom_data` (source: `SDK/http_service.dart`
`sendVP`). The descriptor map names each credential with the path `$.vp.verifiableCredential[<index>]`, format
`jwt_vc`, nested in a `jwt_vp` at path `$` (source: `SDK/openid_vc_vp.dart` `generateVPKx`).

## Status list

### Container

A status list is a signed JWT without disclosures, returned inside `{"statusList": "<JWT>"}` (source:
`VC/service/PublicInfoService.java` `getStatusList`; `SDK/http_service.dart` `getVCList`).

| Part | Field | Content | Reference |
|------|-------|---------|-----------|
| Header | `alg` | `ES256` | (source: `VC/task/StatusListSignTask.java` `signJwt`) |
| Header | `typ` | `JWT` | (source: `VC/task/StatusListSignTask.java` `signJwt`) |
| Header | `kid` | Key id of the status list signing key. This is a separate key from the issuer DID key. | (source: `VC/task/StatusListSignTask.java` `statusListKey`; `VC/service/StatusListService.java` `getStatusListKey`) |
| Header | `jku` | `<base path>api/keys` | (source: `VC/service/StatusListService.java` `generatePublicKeysUri`) |
| Payload | `iss` | Issuer DID | (source: `VC/task/StatusListPrepareTask.java` `issuer`) |
| Payload | `jti` | The status list URL | (source: `VC/task/StatusListPrepareTask.java` `statusListId`) |
| Payload | `sub` | The status list URL followed by `#list` | (source: `VC/vo/Uris.java` `generateStatusListSubjectId`) |
| Payload | `nbf`, `exp` | Time of generation and one day later | (source: `VC/service/StatusListService.java` `loadStatusListPolicy`) |
| Payload | `nonce` | Eight random characters | (source: `VC/task/StatusListSignTask.java` `JWT_PAYLOAD_FIELD_NONCE`) |
| Payload | `vc.@context` | The credentials v1 context and the StatusList2021 v1 context | (source: `VC/service/StatusListService.java` `JSONLD_CONTEXT_W3ID_VC_STATUS_LIST_2021_V1`) |
| Payload | `vc.type` | `["VerifiableCredential", "StatusList2021Credential"]` | (source: `VC/vo/Definition.java` `DEFAULT_STATUS_LIST_CREDENTIAL_TYPE`) |
| Payload | `vc.credentialSubject.statusPurpose` | `revocation` or `suspension` | (source: `VC/task/StatusListPrepareTask.java` `NAME_STATUS_PURPOSE`) |
| Payload | `vc.credentialSubject.encodedList` | The encoded bit string | (source: `VC/task/StatusListPrepareTask.java` `NAME_ENCODED_LIST`) |

### Bit string

- `encodedList` is the standard base64 encoding, with the `+/` alphabet and padding, of a GZIP stream (source:
  `VC/util/ZipUtils.java` `gzipCompressThenBase64`).
- The uncompressed bit string is 16 KB, which is 131072 bits, all zero when created (source:
  `VC/task/StatusListPrepareTask.java` `generateEncodedList`).
- The entry for index `i` is in byte `i / 8`. Within the byte, index `i % 8 = 0` is the most significant bit
  (mask `0x80`) and `i % 8 = 7` is the least significant bit (mask `0x01`) (source:
  `VP/task/StatusListCheckTask.java` `checkFromEncodedList`; `SDK/utils/utils.dart` `bytesToBits`).
- A bit value of 1 means revoked in a revocation list and suspended in a suspension list. A bit value of 0
  means active (source: `VC/task/StatusListPrepareTask.java` `revokedMask` `activeMask`).
- If the decoded bytes do not start with the GZIP magic number, readers on the Java side use them as the bit
  string directly (source: `VP/util/ZipUtils.java` `gzipUncompress`).

## Checks performed by the ministry verifier

The verifier service receives a JSON array of presentation JWTs at `POST /api/presentation/validation`
(source: `VP/web/rest/PresentationResource.java` `validate`). For each presentation it runs the steps below.
Steps 4 to 7 run concurrently for each credential. When several fail, a status list failure is reported
first (source: `VP/service/vp/PresentationServiceAsync.java` `validateVC`).

| Step | Check | Needs network | Reference |
|------|-------|---------------|-----------|
| 1 | Parse the presentation as a compact JWT. | No | (source: `VP/service/vp/PresentationServiceAsync.java` `validateVP`) |
| 2 | Presentation claims: `iss` not blank; first `aud` entry not blank; `jti` not blank; `nbf` present and earlier than now plus 30 seconds; `exp` present and later than now; `nonce` not blank; `vp` present with a `verifiableCredential` member. The list must hold at least one credential. | No | (source: `VP/task/PresentationValidateTask.java` `validateJwtContent`) |
| 3 | For each credential: split into JWT and disclosures; header `typ`, `jku` and `kid` not blank; `iss`, `sub`, `jti`, `nonce` not blank; `nbf` present and earlier than now; `exp` present and later than now; `cnf.jwk` present; the key decoded from the `sub` DID matches `cnf.jwk`; `vc` present; disclosures applied to `credentialSubject`; `type` has at least two entries including `VerifiableCredential`; `credentialStatus` is an object or array whose entries have `statusListCredential`, a non-negative `statusListIndex` and `statusPurpose`; `credentialSchema.id` present; `credentialSubject` present. | No | (source: `VP/task/CredentialValidateTask.java` `validateJwtContent` `extractStatusList`; `VP/task/StatusListCheckTask.java` `StatusListInfo`) |
| 4 | Status, once per `credentialStatus` entry: download `statusListCredential`; read the `statusList` field; check the status list JWT (header `typ`, `jku`, `kid`; `iss`, `sub`, `jti`, `nonce` not blank; `nbf` earlier than now; `exp` later than now; `vc.type` has at least two entries including `StatusList2021Credential`; `encodedList` not empty); download the key set from the status list's own `jku` and select the key whose `kid` matches; verify the ES256 signature; test the bit at `statusListIndex`. Every entry must be 0 for the credential to pass. | Yes | (source: `VP/task/StatusListCheckTask.java` `validate` `resolveStatusListCheckResult`; `VP/task/StatusListValidateTask.java` `validateJwtContent`; `VP/service/ResourceLoadService.java` `loadStatusList` `loadIssuerPublicKey`) |
| 5 | Trust registry: look up the `iss` DID and require status 1. | Yes | (source: `VP/task/FutureTaskService.java` `validateDidStatus`; `VP/service/ResourceLoadService.java` `callFrontendToQueryDid`) |
| 6 | Schema: download the document at `credentialSchema.id` and validate the reconstructed subject claims, which contain only the disclosed fields, against it as a JSON Schema. | Yes | (source: `VP/task/FutureTaskService.java` `validateVcSchema`; `VP/task/SchemaCheckTask.java` `validate`) |
| 7 | Issuer signature: decode the P-256 key from the `iss` DID and verify the ES256 signature of the credential JWT. If the DID cannot be decoded, the key set at the header `jku` is downloaded and the key whose `kid` equals the header `kid` is used. | No when the DID decodes, otherwise yes | (source: `VP/task/FutureTaskService.java` `getIssuerPublicKey` `validateVcProof`; `VP/task/CredentialValidateTask.java` `validateJwtProof`) |
| 8 | All credentials of the presentation carry the same `cnf.jwk`. | No | (source: `VP/service/vp/PresentationServiceAsync.java` `validateVP` `holderPublicKeySet`) |
| 9 | Presentation signature: verify ES256 with the `cnf.jwk` key. | No | (source: `VP/service/vp/PresentationServiceAsync.java` `validateVP`; `VP/task/PresentationValidateTask.java` `validateJwtProof`) |
| 10 | All credentials of the presentation carry the same `sub`. This runs after the presentation signature check, while the response is built; the common value is returned as the holder DID. | No | (source: `VP/service/vp/PresentationServiceAsync.java` `validateVP` `getSub`) |

The service answers with the `aud` value as `clientId`, the `nonce`, the holder DID and, per credential, the
reconstructed credential (source: `VP/service/vp/PresentationServiceAsync.java` `validateVP`). The verifier
front end then applies the checks that depend on its own session:

| Step | Check | Needs network | Reference |
|------|-------|---------------|-----------|
| 11 | `presentation_submission` is well formed. | No | (source: `OIDVP/service/oidvp/VerifierService.java` `verifyPresentation`) |
| 12 | The returned `clientId` equals the client id of the session and the returned `nonce` equals the nonce of the session. | No | (source: `OIDVP/service/oidvp/VerifierService.java` `validateClientIdAndNonce`) |
| 13 | The credentials satisfy the presentation definition of the session. | No | (source: `OIDVP/service/oidvp/VerifierService.java` `evaluatePresentations`) |
| 14 | When `custom_data` is present, it is validated as a JWT against the holder DID. | No | (source: `OIDVP/service/oidvp/VerifierService.java` `validateCustomData`) |

### Trust registry

- The lookup is an HTTP GET of `<registry URL>/<issuer DID>`. The registry URL is the setting
  `url.frontend.query_did` and ends in `/api/did/` (source: `VP/service/ResourceLoadService.java`
  `callFrontendToQueryDid`;
  `core-system/twdiw-vp-handler/src/main/resources/config/liquibase/data/vp_setting_release.csv`
  `url.frontend.query_did`).
- The response is a JSON object with `code`, `msg` and `data`. The verifier reads the integer `data.status`
  (source: `VP/service/dto/frontend/DidInfoResponseDTO.java` `data`; `VP/service/ResourceLoadService.java`
  `callFrontendToQueryDid`).
- Status values: 0 not yet on chain, 1 effective, 2 revoked, 3 failed qualification. Only 1 passes (source:
  `VP/vo/Definition.java` `ISSUER_DID_STATUS_EFFECTIVE`).
- The wallet reads two more members of `data`: `did`, a JWT whose payload is the issuer's DID document, and
  `org`, an object that may contain `x509_type` (source: `SDK/openid_vc_vp.dart` `verifyVC`).
- The wallet looks up one issuer at `<registry host>/api/did/<issuer DID>` and can download the whole registry
  page by page from `<registry host>/api/did?size=20&page=<n>&orgType=1&status=1`, where each entry has `did`,
  `status` and `org` (source: `SDK/http_service.dart` `getVCIssStatus` `getVCIssList`; `SDK/openid_vc_vp.dart`
  `verifyVCOffline`).

### Checks performed by the wallet

The wallet SDK has its own credential check, used when a credential is displayed. It differs from the
verifier service in where the issuer key comes from (source: `SDK/openid_vc_vp.dart` `verifyVC`):

| Check | Needs network |
|-------|---------------|
| Trust registry status of `iss` is 1. | Yes |
| The bit at `statusListIndex` is 0 in every status list. The status list signature is not evaluated. | Yes |
| `sub` equals the `id` of the wallet's own DID document. | No |
| The current time is earlier than `exp`. | No |
| The ES256 signature verifies with `verificationMethod[0].publicKeyJwk` of the DID document returned by the registry. | Yes, for the registry entry |

The same checks can run from previously downloaded registry entries and status lists (source:
`SDK/openid_vc_vp.dart` `verifyVCOffline` `downloadIssList` `downloadAllVCList`).

## Illustrative example

Everything in this section is synthetic. It was generated for this document with throwaway keys and made up
holder data, following the layout described above. It is not a credential issued by any ministry system, the
ministry repository contains no sample credential, and member order and JSON spacing may differ from real
output (inferred). The signature and digests are valid, so the example can be used to exercise a parser.

Issuer key and DID:

```json
{"kty":"EC","crv":"P-256","x":"5WXZHCPBxgN7N-ufG_8LU02GOmragCwQ8fJqz3gJxvo","y":"iBSKD36e5joQt09PzJvUkeLQ-9lYaMJ_GwGNmSR-K7c"}
```

```
did:key:z2dmzD81cofDbrjLsXScDFqT6iCfQHgtRVeAGhFH5fwZcg6pz67nEw9nkrja5bf11SXWMVuLVj9YoiWBZ1RUogbvLLMDyzwG7Eh53at3WwqiRAcQpTsMYUjxpiEXMmSXMk9nkbUJxYVGUUhnaTPg5Wy6JaT8aPLDDMQzJMM7jzdpwGmkU4
```

Holder key and DID:

```json
{"kty":"EC","crv":"P-256","x":"ilhSRlZl2t2WBfZ3avmQRiLHvlDeCymmTRQIY7gxmc8","y":"L5hbw8TWFZH5HvUO5jxsoIQgvMIlLsEz5ducCDrBPlU"}
```

```
did:key:z2dmzD81cofDbrjLsXScDFqT6iCfQHgtRVeAGhFH5fwZcg6q49seoaRa5L9Aoh9KTnkCPQdEhiRVP6xSxuUrb541XP3gp8SARbT8P3xph5uzLwdqVob6nkrSTQXiBycRwYJmGuncYCRpmWcfTm22MybqBLiyJcbia9emPfT8vdLDL3Ka3N
```

Each DID is `did:key:z` followed by the base58 encoding of `0xD1 0xD6 0x03` and the JSON text shown above it,
byte for byte.

Credential as issued, compact form:

```
eyJqa3UiOiJodHRwczovL2lzc3Vlci5leGFtcGxlL2FwaS9rZXlzIiwia2lkIjoia2V5LTEiLCJ0eXAiOiJ2YytzZC1qd3QiLCJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJkaWQ6a2V5OnoyZG16RDgxY29mRGJyakxzWFNjREZxVDZpQ2ZRSGd0UlZlQUdoRkg1ZndaY2c2cTQ5c2VvYVJhNUw5QW9oOUtUbmtDUFFkRWhpUlZQNnhTeHVVcmI1NDFYUDNncDhTQVJiVDhQM3hwaDV1ekx3ZHFWb2I2bmtyU1RRWGlCeWNSd1lKbUd1bmNZQ1JwbVdjZlRtMjJNeWJxQkxpeUpjYmlhOWVtUGZUOHZkTERMM0thM04iLCJuYmYiOjE3NjcyMjU2MDAsImlzcyI6ImRpZDprZXk6ejJkbXpEODFjb2ZEYnJqTHNYU2NERnFUNmlDZlFIZ3RSVmVBR2hGSDVmd1pjZzZwejY3bkV3OW5rcmphNWJmMTFTWFdNVnVMVmo5WW9pV0JaMVJVb2didkxMTUR5endHN0VoNTNhdDNXd3FpUkFjUXBUc01ZVWp4cGlFWE1tU1hNazlua2JVSnhZVkdVVWhuYVRQZzVXeTZKYVQ4YVBMRERNUXpKTU03anpkcHdHbWtVNCIsImNuZiI6eyJqd2siOnsia3R5IjoiRUMiLCJjcnYiOiJQLTI1NiIsIngiOiJpbGhTUmxabDJ0MldCZlozYXZtUVJpTEh2bERlQ3ltbVRSUUlZN2d4bWM4IiwieSI6Ikw1aGJ3OFRXRlpINUh2VU81anhzb0lRZ3ZNSWxMc0V6NWR1Y0NEckJQbFUifX0sImV4cCI6MTc5ODc2MTU5OSwidmMiOnsiQGNvbnRleHQiOlsiaHR0cHM6Ly93d3cudzMub3JnLzIwMTgvY3JlZGVudGlhbHMvdjEiXSwidHlwZSI6WyJWZXJpZmlhYmxlQ3JlZGVudGlhbCIsIkV4YW1wbGVNZW1iZXJDcmVkZW50aWFsIl0sImNyZWRlbnRpYWxTdGF0dXMiOlt7InR5cGUiOiJTdGF0dXNMaXN0MjAyMUVudHJ5IiwiaWQiOiJodHRwczovL2lzc3Vlci5leGFtcGxlL2FwaS9zdGF0dXMtbGlzdC9FeGFtcGxlTWVtYmVyQ3JlZGVudGlhbC9yMCM3Iiwic3RhdHVzTGlzdEluZGV4IjoiNyIsInN0YXR1c0xpc3RDcmVkZW50aWFsIjoiaHR0cHM6Ly9pc3N1ZXIuZXhhbXBsZS9hcGkvc3RhdHVzLWxpc3QvRXhhbXBsZU1lbWJlckNyZWRlbnRpYWwvcjAiLCJzdGF0dXNQdXJwb3NlIjoicmV2b2NhdGlvbiJ9LHsidHlwZSI6IlN0YXR1c0xpc3QyMDIxRW50cnkiLCJpZCI6Imh0dHBzOi8vaXNzdWVyLmV4YW1wbGUvYXBpL3N0YXR1cy1saXN0L0V4YW1wbGVNZW1iZXJDcmVkZW50aWFsL3MwIzciLCJzdGF0dXNMaXN0SW5kZXgiOiI3Iiwic3RhdHVzTGlzdENyZWRlbnRpYWwiOiJodHRwczovL2lzc3Vlci5leGFtcGxlL2FwaS9zdGF0dXMtbGlzdC9FeGFtcGxlTWVtYmVyQ3JlZGVudGlhbC9zMCIsInN0YXR1c1B1cnBvc2UiOiJzdXNwZW5zaW9uIn1dLCJjcmVkZW50aWFsU2NoZW1hIjp7ImlkIjoiaHR0cHM6Ly9pc3N1ZXIuZXhhbXBsZS9hcGkvc2NoZW1hL0V4YW1wbGVNZW1iZXJDcmVkZW50aWFsIiwidHlwZSI6Ikpzb25TY2hlbWEifSwiY3JlZGVudGlhbFN1YmplY3QiOnsiX3NkIjpbIjR3cUVFT2w5X1dSN1ZrME81Y1RUMEdQNV8ydmQ2aWEwQ25RY0xZUjc0MFkiLCI4bkdqSURwcWx6MWR0UWk5Mlc3bXA3T2NnT245U0RsUng3aVpfVXR0SUhNIl0sIl9zZF9hbGciOiJzaGEtMjU2In19LCJub25jZSI6IkExQjJDM0Q0IiwianRpIjoiaHR0cHM6Ly9pc3N1ZXIuZXhhbXBsZS9hcGkvY3JlZGVudGlhbC8wMDAwMDAwMC0wMDAwLTQwMDAtODAwMC0wMDAwMDAwMDAwMDEifQ.ZEGYYkqx8nPIc5MHPQdEUkMRWK-ZDT-1fJdFwjZjFv0WdurDPVGvgvogTX3w_W_bdbaYLc76EGouq5nuzR5oCA~WyJPWE8zSVBYTnFpdUVqTUp2T3YxWHl3IiwibmFtZSIsIkV4YW1wbGUgSG9sZGVyIl0~WyJNbUcwcVB2bFMwZkFFSnNjeHhxY3RRIiwibWVtYmVySWQiLCJBMDAwMDAwMDAxIl0
```

Decoded header:

```json
{
  "jku": "https://issuer.example/api/keys",
  "kid": "key-1",
  "typ": "vc+sd-jwt",
  "alg": "ES256"
}
```

Decoded payload, with the two DIDs shortened:

```json
{
  "sub": "did:key:z2dmzD81...L3Ka3N",
  "nbf": 1767225600,
  "iss": "did:key:z2dmzD81...GmkU4",
  "cnf": {
    "jwk": {
      "kty": "EC",
      "crv": "P-256",
      "x": "ilhSRlZl2t2WBfZ3avmQRiLHvlDeCymmTRQIY7gxmc8",
      "y": "L5hbw8TWFZH5HvUO5jxsoIQgvMIlLsEz5ducCDrBPlU"
    }
  },
  "exp": 1798761599,
  "vc": {
    "@context": ["https://www.w3.org/2018/credentials/v1"],
    "type": ["VerifiableCredential", "ExampleMemberCredential"],
    "credentialStatus": [
      {
        "type": "StatusList2021Entry",
        "id": "https://issuer.example/api/status-list/ExampleMemberCredential/r0#7",
        "statusListIndex": "7",
        "statusListCredential": "https://issuer.example/api/status-list/ExampleMemberCredential/r0",
        "statusPurpose": "revocation"
      },
      {
        "type": "StatusList2021Entry",
        "id": "https://issuer.example/api/status-list/ExampleMemberCredential/s0#7",
        "statusListIndex": "7",
        "statusListCredential": "https://issuer.example/api/status-list/ExampleMemberCredential/s0",
        "statusPurpose": "suspension"
      }
    ],
    "credentialSchema": {
      "id": "https://issuer.example/api/schema/ExampleMemberCredential",
      "type": "JsonSchema"
    },
    "credentialSubject": {
      "_sd": [
        "4wqEEOl9_WR7Vk0O5cTT0GP5_2vd6ia0CnQcLYR740Y",
        "8nGjIDpqlz1dtQi92W7mp7OcgOn9SDlRx7iZ_UttIHM"
      ],
      "_sd_alg": "sha-256"
    }
  },
  "nonce": "A1B2C3D4",
  "jti": "https://issuer.example/api/credential/00000000-0000-4000-8000-000000000001"
}
```

Disclosures:

| Decoded JSON | Disclosure as transmitted | Digest in `_sd` |
|--------------|---------------------------|-----------------|
| `["OXO3IPXNqiuEjMJvOv1Xyw","name","Example Holder"]` | `WyJPWE8zSVBYTnFpdUVqTUp2T3YxWHl3IiwibmFtZSIsIkV4YW1wbGUgSG9sZGVyIl0` | `4wqEEOl9_WR7Vk0O5cTT0GP5_2vd6ia0CnQcLYR740Y` |
| `["MmG0qPvlS0fAEJscxxqctQ","memberId","A000000001"]` | `WyJNbUcwcVB2bFMwZkFFSnNjeHhxY3RRIiwibWVtYmVySWQiLCJBMDAwMDAwMDAxIl0` | `8nGjIDpqlz1dtQi92W7mp7OcgOn9SDlRx7iZ_UttIHM` |

Each digest is the base64url encoding of the SHA-256 hash of the middle column.

A presentation that discloses only `name` carries the credential as the same JWT followed by
`~WyJPWE8zSVBYTnFpdUVqTUp2T3YxWHl3IiwibmFtZSIsIkV4YW1wbGUgSG9sZGVyIl0~`. The presentation JWT around it has
this decoded header and payload, and is signed with the holder key:

```json
{
  "typ": "JWT",
  "alg": "ES256",
  "jwk": {
    "kty": "EC",
    "crv": "P-256",
    "x": "ilhSRlZl2t2WBfZ3avmQRiLHvlDeCymmTRQIY7gxmc8",
    "y": "L5hbw8TWFZH5HvUO5jxsoIQgvMIlLsEz5ducCDrBPlU"
  }
}
```

```json
{
  "sub": "did:key:z2dmzD81...L3Ka3N",
  "aud": "<client_id of the request>",
  "iss": "did:key:z2dmzD81...L3Ka3N",
  "nbf": 1767312000,
  "vp": {
    "context": ["https://www.w3.org/2018/credentials/v1"],
    "type": ["VerifiablePresentation"],
    "verifiableCredential": ["<header>.<payload>.<signature>~WyJPWE8zSVBYTnFpdUVqTUp2T3YxWHl3IiwibmFtZSIsIkV4YW1wbGUgSG9sZGVyIl0~"]
  },
  "exp": 1769904000,
  "nonce": "<nonce of the request>",
  "jti": "https://digitalwallet.moda:8443/vp/api/presentation/00000000-0000-4000-8000-000000000002"
}
```

A new status list, 16 KB of zero bits, has this `encodedList`. The GZIP header bytes vary between
compressors, so only the decompressed content is comparable:

```
H4sIAAAAAAAC/+3BMQEAAADCoPVPbQwfoAAAAAAAAAAAAAAAAAAAAIC3AYbSVKsAQAAA
```

## Observed in the sandbox

This section records what one run against the ministry's sandbox showed on December 16, 2026. It is kept
apart from the rest of the document, which is derived from the source code. One credential was issued from a
credential type created for the test, with two holder data fields and a validity period of one year, to a
wallet application, and was then read back with the issuer service's lookup call. The steps are in
[testing-with-the-sandbox.md](testing-with-the-sandbox.md). The status list its status entry names and the
key set that list names were then downloaded and run through the command line tool together with the
credential. Identifiers, keys and the text of the credential and of the status list are left out on purpose.

Each statement describes that one credential, that one status list or that one answer. None of them was
checked on a second credential or on a second list.

### What the lookup call returned

- The text returned for the credential was the JWS only: three parts separated by `.`, with no `~` and no
  disclosure (observed: sandbox, December 16, 2026). This agrees with the source, where the issuer stores the
  credential without its disclosures.
- The disclosures were delivered to the wallet and were not part of this answer, so their text, the salts
  and the end of the issued string were not seen (observed: sandbox, December 16, 2026).

### Header

| Field | Value seen |
|-------|------------|
| `alg` | `ES256` |
| `typ` | `vc+sd-jwt` |
| `kid` | `key-1` |
| `jku` | `https://issuer-vc.wallet.gov.tw/api/keys` |

All four agree with [JOSE header](#jose-header) (observed: sandbox, December 16, 2026).

### Payload

The members seen were `sub`, `nbf`, `iss`, `cnf`, `exp`, `nonce`, `jti` and `vc`. An `iat` member was not
among them (observed: sandbox, December 16, 2026).

| Member | What was seen |
|--------|---------------|
| `sub` | A `did:key` identifier |
| `iss` | A `did:key` identifier |
| `cnf` | An object with `jwk`, a P-256 key |
| `nbf`, `exp` | `exp` was `nbf` plus one year, the validity period set for the credential type |
| `nonce` | Present |
| `jti` | `https://issuer-vc.wallet.gov.tw/api/credential/<UUID>` |
| `vc` | An object with the members below |

The members seen in `vc` were `@context`, `type`, `credentialStatus`, `credentialSchema` and
`credentialSubject`. The members `id`, `issuer`, `issuanceDate` and `expirationDate` were not among them
(observed: sandbox, December 16, 2026).

| Member of `vc` | What was seen |
|----------------|---------------|
| `type` | `VerifiableCredential` and the credential type. The credential type is the value the sandbox calls `vcUid`: for a general account, the code of the credential type prefixed with `00000000_`. |
| `credentialStatus` | One entry: type `StatusList2021Entry`, purpose `revocation`, list address `https://issuer-vc.wallet.gov.tw/api/status-list/<vcUid>/r0`, index 0. There was no suspension entry. The member was a single object, not an array. |
| `credentialSchema` | An `id` under `https://frontend-uat.wallet.gov.tw/api/schema/` |
| `credentialSubject` | `_sd` with two digests, one for each holder data field, and `_sd_alg` |

All rows are (observed: sandbox, December 16, 2026). They agree with [Payload claims](#payload-claims) and
[The `vc` claim](#the-vc-claim) except for the number of status entries.

### Verification with this library

The command line tool of this library, built from the main branch, reported the credential as valid with no
disclosed claims (observed: sandbox, December 16, 2026):

- The P-256 key decoded from the `did:key` in `iss`, by the steps in
  [Getting the P-256 key from a DID](#getting-the-p-256-key-from-a-did), verified the ES256 signature.
- The `typ` header, the validity period and the agreement of `sub` and `cnf.jwk` passed.
- The disclosure check was not exercised, because the input held no disclosure.

### Trust registry lookup

An HTTP GET of `https://frontend-uat.wallet.gov.tw/api/did/<issuer DID>`, sent without an access token,
answered with `code` 0, `data.status` 1 and the name of the issuer's organization (observed: sandbox,
December 16, 2026). The name is returned in Traditional Chinese and reads "Digital Credential Wallet Sandbox"
in English. Whether `code` was written as a number or as a string was not recorded.

### Status list

The list was downloaded from the address in the status entry of the credential, and the key set from the
address in the `jku` of the list header. Both addresses are public and answered without an access token
(observed: sandbox, December 16, 2026).

- The answer for the list was a JSON object with one member, `statusList`, holding a JWT (observed: sandbox,
  December 16, 2026). This agrees with [Container](#container).
- The answer for the key set was a JSON object with a `keys` array of two P-256 keys, with the `kid` values
  `key-1` and `key-2` (observed: sandbox, December 16, 2026). This agrees with
  [Endpoints that publish issuer material](#endpoints-that-publish-issuer-material).

The header of the list:

| Field | Value seen |
|-------|------------|
| `alg` | `ES256` |
| `typ` | `JWT` |
| `kid` | `key-2` |
| `jku` | Present, the address the key set was downloaded from |

The members seen in the payload were `iss`, `sub`, `jti`, `nbf`, `exp`, `nonce` and `vc`:

| Member | What was seen |
|--------|---------------|
| `iss` | Present |
| `sub` | The list address followed by `#list` |
| `jti` | The list address, `https://issuer-vc.wallet.gov.tw/api/status-list/<vcUid>/r0`, exactly as the status entry of the credential gives it |
| `nbf`, `exp` | `exp` was `nbf` plus exactly one day |
| `nonce` | Present |
| `vc.type` | `VerifiableCredential` and `StatusList2021Credential` |
| `vc.credentialSubject.statusPurpose` | `revocation` |
| `vc.credentialSubject.encodedList` | Standard base64 of a GZIP member that expanded to 16384 bytes, all zero |

All rows of both tables are (observed: sandbox, December 16, 2026). They agree with [Container](#container)
and [Bit string](#bit-string). The other members of `vc` were not recorded.

The command line tool of this library, given the credential, the list and the key set, took the key `key-2`
from the key set, accepted the list for the status entry, reported the bit at index 0 as 0, not set, and
reported the credential as valid (observed: sandbox, December 16, 2026). So the ES256 signature of the list
verified under the key the list names, and its `typ`, validity period, `jti`, `vc.type`, purpose, encoding
and size passed the checks of this library.

A list with a bit set was not seen: the credential was not revoked, and every bit of the list was 0.

### Not exercised

No presentation was produced or verified. The verifier service, revocation through the issuer service, a
status list with a bit set, a suspension list, the schema check and the production services were not
exercised.

## Open questions

The ministry source does not settle the following points. Where the sandbox run of December 16, 2026 settles
a point, or a part of one, the item says so and the rest stays open.

1. **Issuer DID serialization.** The issuer DID is created by the registry service from the public JWK that
   the issuer sends. That service is not in the repository. Which JWK members it embeds (for example whether
   `kid` is included), in which order and with which spacing is unknown. Verifiers parse the embedded text as
   JSON, so they do not depend on it. **Answered in part:** the issuer DID of the sandbox credential decoded
   by the documented steps into a P-256 key, and that key verified the credential's signature (observed:
   sandbox, December 16, 2026). The members, order and spacing of the embedded text were not recorded.
2. **Trust registry interface.** The registry is only visible through its callers. The Java verifier models
   `code` as an integer while the wallet compares it with the string `'0'`. How the `data.did` JWT is signed,
   and by whom, is not shown. **Answered in part:** the sandbox registry answers a lookup of
   `/api/did/<issuer DID>` without an access token, with `code` 0 and `data.status` 1 for the sandbox issuer
   (observed: sandbox, December 16, 2026). The JSON type of `code` and the signing of `data.did` stay open.
3. **Library decisions.** The exact JSON text of a disclosure, the salt length, the order of the `_sd`
   array, the default `@context`, the removal of `id`, `issuer`, `issuanceDate` and `expirationDate` from `vc`,
   the absence of `iat` and whether the issued string ends with `~` are decided by the SD-JWT and credential
   libraries. They are marked as inferred above and should be confirmed against a real credential.
   **Answered in part:** the sandbox credential had no `iat`, and its `vc` had none of `id`, `issuer`,
   `issuanceDate` and `expirationDate` (observed: sandbox, December 16, 2026). The value of `@context` was
   not recorded. The points about disclosures and the trailing `~` stay open, because no disclosure was seen.
4. **Claims that stay in clear text.** The SD-JWT encoder keeps a fixed set of claim names undisclosed by
   default. Whether a holder data field with such a name can appear in `credentialSubject` next to `_sd` has
   not been confirmed.
5. **Nested and array values.** The wallet handles array element disclosures and `{"...": "<digest>"}`
   placeholders. Whether the issuer produces them depends on how the SD-JWT encoder treats holder data that
   contains arrays or nested objects. The wallet also assumes disclosure contents are strings; whether any
   credential type carries numbers, booleans or objects is unknown.
6. **Coordinate length in holder keys.** JWKs produced on Android can carry coordinates of 31, 32 or 33
   bytes. Whether deployed wallets normalize them before the DID is built has not been confirmed.
7. **Time zone.** Issuance and expiration are converted with the server's default time zone, and the source
   carries an unresolved note about UTC versus UTC+8. This affects day boundaries when explicit dates are
   used.
8. **Status entries on reissued credentials.** Credentials reissued for a device transfer carry a single
   revocation entry. Whether such credentials can be suspended, and how, is not shown.
9. **Purpose of `nonce` in credentials and status lists.** The issuer adds a random `nonce` and the verifier
   only requires it to be present. Its purpose is not stated.
10. **Wallet applications.** The presentation layout above comes from the Dart SDK. The native Android and
    iOS applications that embed it were not examined, so differences introduced at that level are unknown.
11. **Real samples.** The repository has no test fixture with a real credential, presentation or status list.
    The example in this document is synthetic. **Answered in part:** the header and payload members of one
    sandbox credential were compared with this document, and the credential verified with this library
    (observed: sandbox, December 16, 2026). The status list of that credential and its key set were compared
    with this document too, and the list verified with this library (observed: sandbox, December 16, 2026).
    Neither is stored in the repository. No real disclosure, presentation, suspension list or status list
    with a bit set has been examined.
12. **When a suspension entry appears.** The issuer source gives every newly issued credential a revocation
    entry and a suspension entry. The sandbox credential carried a revocation entry only (observed: sandbox,
    December 16, 2026). Whether the sandbox runs other code than the commit read for this document, whether
    the suspension entry depends on the credential type or on a setting, and what production credentials
    carry are not known.
13. **What the issuer's lookup call returns.** **Answered:** the lookup of an issued credential returns the
    JWS without disclosures, in the source (source: `VC/service/CredentialService.java` `queryByNonce`) and
    in the sandbox (observed: sandbox, December 16, 2026). A credential with its disclosures can only be
    taken from the wallet's side of the issuance exchange or from a presentation.
