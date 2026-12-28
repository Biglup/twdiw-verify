# Demonstration of a post-quantum issuer signature

A test issuer, a simulated wallet and a verifier, all in Python, that exchange the same credential twice: once
signed with ES256, as the wallet's credentials are today, and once signed with ML-DSA-65. The key of the
holder is a P-256 key in both cases. The verifier uses the
[experimental ML-DSA-65 option](../../docs/post-quantum.md) of the library.

**Everything is simulated and synthetic.** The three roles run in one process, use no network and open no
port. They hand each other the texts that would cross the wire. Only the command line tool of the verifier is a
process of its own. Nothing was tried with the official app on a phone. This is independent work, not
affiliated with the ministry and not endorsed by it.

The report has five parts:

1. The same exchange with both issuers, step by step, with the sizes of what is sent.
2. A credential of each kind in one presentation.
3. Attempts that must be refused, such as a changed claim or a replayed presentation.
4. Genuine and forged credentials before, during and after a migration of the trust list.
5. An attack that a post-quantum issuer signature does not stop.

| File | Content |
|------|---------|
| [demo.py](demo.py) | The command line. Start reading here. |
| [scenarios.py](scenarios.py) | What is tried, and how each attempt has to end. |
| [issuer.py](issuer.py) | The issuer, which signs with ES256 or ML-DSA-65. |
| [wallet.py](wallet.py) | The simulated wallet. |
| [verifier.py](verifier.py) | The verifier: the request, the trust list and the call of the command line tool. |
| [jose.py](jose.py) | The encodings, identifiers and signatures the roles share. |
| [report.py](report.py) | The report as text and as a page, in English and in Traditional Chinese. |
| [tests](tests) | The unit tests. |

The issuer signs with the [cryptography](https://cryptography.io/) package, which
[requirements.txt](requirements.txt) pins. The verifier runs `twdiw-verify-cli`, the command line tool of the C
library. The two sides of an ML-DSA-65 signature are therefore independent implementations. The page also uses
the QR code encoder of the [Python example](../python).

## Running it

Python 3.10 or newer, CMake and a C compiler. From the root of the repository:

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DTOOLS_ENABLED=ON -DTWDIW_ML_DSA_ENABLED=ON
cmake --build build --target twdiw-verify-cli

python3 -m venv build/venv
. build/venv/bin/activate
pip install -r examples/pq-demo/requirements.txt

python examples/pq-demo/demo.py
```

The report has 35 results. Four of them are marked `DANGER`: in them an attacker is accepted, and that is the
expected result. The exit code is 0 when every result is the expected one, 1 when one is not, and 2 when the
demonstration could not run or could not write the page.

`--html` also writes the report as a page, one file that loads nothing else. `--language` chooses the language
of both:

```bash
python examples/pq-demo/demo.py --html build/report.en.html
python examples/pq-demo/demo.py --html build/report.zh-TW.html --language zh-TW
```

`--cli` names the command line tool when it is not `build/tools/twdiw-verify-cli`. Every run makes new keys
and does not store them.

The unit tests need the same tool and the same virtual environment:

```bash
python -m unittest discover -s examples/pq-demo/tests
```

## What it proves

- The credential format can carry an ML-DSA-65 issuer signature. Only the issuer identifier, the `alg` of the
  header and the signature change.
- A P-256 holder key can present such a credential, alone or together with an ES256 one.
- The library verifies ML-DSA-65 signatures that another implementation made, and refuses the attempts of
  part 3 with both issuers.
- Accepting ML-DSA-65 is not enough. A forged ES256 credential is accepted until the ES256 identifier of the
  issuer leaves the trust list.

## What it does not prove

- **That the wallet app works with such a credential.** The wallet here is a simulation written after reading
  the source of the app.
- **That the ministry's trust registry takes the new identifier.** The trust list here is a set in the memory
  of the simulated verifier.
- **That a quantum computer can or cannot do something.** The attacker is handed the P-256 private key such a
  computer would find.
- **That the holder is protected.** The holder key is still P-256. Two of the four `DANGER` results show an
  attacker who has it.
- **Anything about revocation.** Status lists are not checked here, and the library verifies them with ES256
  only.
- **How long verification takes.** The sizes are those of one synthetic credential.
  [post-quantum.md](../../docs/post-quantum.md#cost) has the measured times.

## What would have to change

**The app.** This was read in the published source,
[moda-gov-tw/TWDIW-official-app](https://github.com/moda-gov-tw/TWDIW-official-app/tree/ec02482) at commit
`ec02482`, folder `APP/APPSDK/lib`. It was not tried on a phone, and the app in the stores may differ.

| Function | What it does | Change |
|----------|--------------|--------|
| `applyVCKx` in `openid_vc_vp.dart` | Returns the credential the issuer sent, to be stored, without checking its signature. | None found |
| `generateVPKx` in `openid_vc_vp.dart` | Signs the presentation with ES256 and the key of the phone, without looking at the algorithm of the issuer. | None found |
| `verifyVC` and `verifyVCOffline` in `openid_vc_vp.dart` | Check the issuer signature with the key the trust registry gives, through the two functions below. | Choose the algorithm by the type of the key |
| `convertJwkToECPublicKey` in `did_key_gen.dart`, `verifyJwt` in `utils/utils.dart` | Read a P-256 key and verify with it. | Add the same for ML-DSA-65 |

The Android app runs its check again before it presents a credential. The app therefore has to be updated
before it can be relied on to present one signed with ML-DSA-65.

**The issuer.** It needs an ML-DSA-65 key and, because the identifier contains the public key, a new
identifier. Holders need new credentials signed with that key before verifiers stop trusting the old
identifier.

**The verifiers.** They need a library that verifies ML-DSA-65, room for larger presentations and the new
identifier on their trust list. The verifier here takes a form of up to 65536 bytes, like the other examples:
four of its ML-DSA-65 credentials fit in one presentation, five do not. The protection starts when the ES256
identifier leaves the list.

**The trust registry.** It would have to list the new identifier and give its ML-DSA-65 key. The app marks a
credential as invalid when its issuer is not listed.
