---
'@credo-ts/core': patch
---

Verifying a W3C VC 2.0 Data Integrity credential now rejects it when its `@context` has a value that a proof does not cover. The JCS cryptosuites accept contexts that were added after signing, and such a context can change the expanded `type`.
