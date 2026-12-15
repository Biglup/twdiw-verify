# Example verifier in TypeScript

A small verifier service written with the [TypeScript binding](../../bindings/typescript) of twdiw-verify. It
shows a link and a QR code, receives the presentation a wallet sends in answer, verifies it with
`verifyPresentation` and stores the result in a SQLite database. It does what [SPEC.md](../SPEC.md) says,
like every example in [examples](..).

**A demonstration. It is not hardened and must not be exposed to the Internet as it is**, see
[Security](#security).

| File | Content |
|------|---------|
| [src/verifier.ts](src/verifier.ts) | The service: the sessions, the request object, the paths and the database. Start reading here. |
| [src/qr.ts](src/qr.ts) | The QR code of the page. |

The only package the example needs at run time is the binding. The HTTP server, the ES256 signature of the
request object and the database are modules of Node: `node:http`, `node:crypto` and `node:sqlite`. `qr.ts` is
there so that no package has to be installed and nothing is fetched to draw the page.

## Node version

**Node 22.13 or newer.** The binding itself runs on Node 20.11.1, and this example does not, because of the
database:

- `node:sqlite` does not exist in Node 20.11.1. Node 22.12.0 loads it only with the `--experimental-sqlite`
  flag, and Node 22.13.0 loads it without one.
- On Node 22 the module is experimental and Node prints `ExperimentalWarning: SQLite is an experimental
  feature and might change at any time` when the service starts. Node 24.24.0 printed no warning.

A package would have made the example run on Node 20 as well. The module of Node was chosen because it adds
nothing to install and nothing to trust: no native code to compile or to download, and no dependency beside
the binding. An integrator on Node 20, or one who does not want an experimental module, replaces the
calls on `DatabaseSync` in `verifier.ts`, which are in the constructor, in `store` and in `results`, with the
SQLite package they already use.

The example was run on Node 22.13.0, 22.23.2 and 24.24.0, on x86-64 Linux.

## Running it

The binding is built from a checkout first, which needs Emscripten, see
[Building from a checkout](../../bindings/typescript/README.md#building-from-a-checkout). From the root of the
repository:

```bash
(cd bindings/typescript && npm ci && npm run build)

cd examples/typescript
npm ci
npm run build

node dist/verifier.js --type ExampleMemberCredential --field name --field memberId
```

`npm run build` compiles the sources to `dist`, and `npm run typecheck` checks them without writing anything.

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
node dist/verifier.js --type ExampleMemberCredential --field name --field memberId --now 1781000000
```

In another terminal, from the root of the repository, with Python 3.10 or newer:

```bash
python3 -m venv .venv
. .venv/bin/activate
pip install -r e2e/requirements.txt
python e2e/mock_wallet.py http://127.0.0.1:8080
```

The wallet prints the answer of the service, and the page and `http://127.0.0.1:8080/results` show the stored
result. The [end to end test](../README.md#the-end-to-end-test) runs every scenario this way.

## Trying it with a real wallet

The phone has to reach the service, so it must listen on an address of the local network and name that
address in the link. The type and the fields are those of a credential the wallet holds:

```bash
node dist/verifier.js --listen 192.168.0.100:8080 --base-url http://192.168.0.100:8080 \
    --type <credential type> --field <field name>
```

Open `http://192.168.0.100:8080/` on the computer and scan the QR code with the scanner inside the wallet app.
Bound to that address the service can be reached by every device on the network, with no authentication:
stop it when the test is done.

**This example has not been run with a real wallet.** It was run with the mock wallet only. An earlier form
of the same receiver, written in Python, received a presentation from the official wallet app on an iPhone
once, on December 16, 2026. Whether the wallet completes the exchange with this example, over plain `http` on
a local network, is not known until someone tries.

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
