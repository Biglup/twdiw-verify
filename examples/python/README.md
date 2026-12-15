# Example verifier in Python

A small verifier service written with the [Python binding](../../bindings/python) of twdiw-verify. It shows a
link and a QR code, receives the presentation a wallet sends in answer, verifies it with
`verify_presentation` and stores the result in a SQLite database. It does what [SPEC.md](../SPEC.md) says,
like every example in [examples](..).

**A demonstration. It is not hardened and must not be exposed to the Internet as it is**, see
[Security](#security).

| File | Content |
|------|---------|
| [verifier.py](verifier.py) | The service: the sessions, the request object, the paths and the database. Start reading here. |
| [qr.py](qr.py) | The QR code of the page. |

The example needs two packages: the binding, and [cryptography](https://cryptography.io/),
which makes the key of the service and the ES256 signature of the request object.
[requirements.txt](requirements.txt) pins it. The HTTP server is `http.server` and the database is `sqlite3`,
both of the standard library. `qr.py` is there so that nothing is fetched to draw the page.

## Running it

Python 3.10 or newer, and a C compiler for the binding. From the root of the repository:

```bash
python3 -m venv .venv
. .venv/bin/activate
pip install ./bindings/python -r examples/python/requirements.txt

python examples/python/verifier.py --type ExampleMemberCredential --field name --field memberId
```

The service says where it listens and what its identifier is, and `http://127.0.0.1:8080/` shows the link, the
QR code and the newest results. [SPEC.md](../SPEC.md#command-line) lists the options. The results are kept in
`verifier.sqlite3` in the current folder unless `--database` names another file:

```bash
sqlite3 verifier.sqlite3 'SELECT id, valid, error, holder FROM results; SELECT * FROM claims;'
```

## Trying it with the mock wallet

The [mock wallet](../../e2e/mock_wallet.py) presents a synthetic credential signed with the test-only keys of
the repository. That credential is valid at one fixed time, so the service has to run with that time as its
clock:

```bash
python examples/python/verifier.py --type ExampleMemberCredential --field name --field memberId --now 1781000000
```

In another terminal, with the same virtual environment:

```bash
pip install -r e2e/requirements.txt
python e2e/mock_wallet.py http://127.0.0.1:8080
```

The wallet prints the answer of the service, and the page and `http://127.0.0.1:8080/results` show the stored
result. The [end to end test](../README.md#the-end-to-end-test) runs every scenario this way.

## Trying it with a real wallet

The phone has to reach the service, so it must listen on an address of the local network and name that
address in the link. The type and the fields are those of a credential the wallet holds:

```bash
python examples/python/verifier.py --listen 192.168.0.100:8080 --base-url http://192.168.0.100:8080 \
    --type <credential type> --field <field name>
```

Open `http://192.168.0.100:8080/` on the computer and scan the QR code with the scanner inside the wallet app.
Bound to that address the service can be reached by every device on the network, with no authentication:
stop it when the test is done.

**This example has not been run with a real wallet.** It was run with the mock wallet only. An earlier form
of the same receiver received a presentation from the official wallet app on an iPhone once, on
December 16, 2026. Whether the wallet completes the exchange with this example, over plain `http` on a local
network, is not known until someone tries.

## Security

- The service is a demonstration and is not hardened. It must not be exposed to the Internet as it is, and
  it binds to `127.0.0.1` unless `--listen` says otherwise.
- It is not registered with any trust registry.
- It does not check whether an issuer is trusted and does not check revocation or suspension. A stored
  result that is valid says that the signatures, the validity periods, the holder binding, the audience and
  the nonce are right, see
  [What is checked and what is not](../../README.md#what-is-checked-and-what-is-not). It does not say that
  the issuer is one to believe, and the example does not compare the credential with what it asked for.
- It opens no connection of its own.
- It has no authentication, no rate limit and no TLS. Whoever can reach it reads every stored result.
- The body of a request is capped at 65536 bytes, a client has 10 seconds to send its request, and a state
  expires after 300 seconds and is answered once.
