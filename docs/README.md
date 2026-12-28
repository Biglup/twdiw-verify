# Documentation

| Document | Read it when |
|----------|--------------|
| [architecture.md](architecture.md) | You want to see how the library fits with the wallet, issuers, the trust registry and your application |
| [integration.md](integration.md) | You are planning a deployment and need to know what your application must still do |
| [assurance.md](assurance.md) | You are evaluating the library: MISRA, proofs, fuzzing, sanitizers, and their limits |
| [platform.md](platform.md) | You are linking the C library into a product: symbols, threads, stack, tested platforms |
| [command-line.md](command-line.md) | You want to check a credential, presentation or status list from a terminal |
| [credential-format.md](credential-format.md) | You need the exact wire format of credentials, presentations and status lists |
| [post-quantum.md](post-quantum.md) | You want to try the experimental verification of issuers that sign with ML-DSA-65 |
| [testing-with-the-sandbox.md](testing-with-the-sandbox.md) | You want to run real sandbox credentials through the library |
| [Doxyfile](Doxyfile) | You want the C API reference: run `doxygen docs/Doxyfile`, then open `build/docs/html/index.html` |

Language bindings have their own guides under [bindings/](../bindings/README.md). Example verifier services are
in [examples/](../examples/README.md).
