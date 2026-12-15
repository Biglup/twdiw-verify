# MISRA Compliance

The C sources under `lib/src` and `lib/include` use the MISRA C:2012 guidelines as their coding standard.

Compliance is checked with cppcheck and its MISRA addon on every pull request. The rule texts are licensed
material and are not part of this repository. CI reads them from a repository secret.

## Deviations

| Rule | Category | Rationale |
|------|----------|-----------|
| 15.5: A function should have a single point of exit at the end | Advisory | Argument checks return early so the main logic of each function stays unindented and easy to review. |

There are no deviations from required or mandatory rules.

## Design choices that keep the deviation list short

- The library does not allocate memory. Every function writes into buffers supplied by the caller.
- The library does not perform input or output.

## Running the check locally

Place a copy of the MISRA C:2012 rule texts at `scripts/misra/misra2012` (the path is ignored by git), then run:

```bash
./scripts/misra/check_misra.sh -c /usr/bin -o ./scripts/misra/.results
```
