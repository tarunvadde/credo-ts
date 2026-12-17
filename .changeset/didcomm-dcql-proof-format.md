---
'@credo-ts/didcomm': minor
---

Add the DCQL proof format for present-proof v2 (Aries RFC 0882). `DidCommDcqlProofFormatService` requests and presents `dc+sd-jwt`, `vc+sd-jwt` and `ldp_vc` credentials with a DCQL query, over a connection, out of band without a handshake, or connectionless with a `~service`. The format is experimental and could have unexpected breaking changes. The holder checks that the request `audience` names the verifier it answers to.

A request received without a connection that fails these checks is rejected without a problem report, because there is no connection to send it over.

The verifier rejects a KB-JWT or `vp+sd-jwt` whose `iat` is older than the `maxPresentationAgeSeconds` constructor option (default 300) plus `validitySkewSeconds`.

Two limits come from core. A `vc+sd-jwt` with a `credentialStatus` is rejected, because Credo can't check W3C VC 2.0 status yet. A `vc+sd-jwt` can only be presented when the agent created the DID it signs with (its `credentialSubject.id`, or its `cnf.kid` DID when it has no subject).

`ldp_vc` covers VC Data Model 1.1 and 2.0 credentials secured with Data Integrity, presented in a Verifiable Presentation with a Data Integrity proof. The proof has `challenge` equal to the request `nonce` and `domain` equal to the request `audience`. An `ldp_vc` credential can only be presented when the agent created the DID in its one `credentialSubject.id`. An `ldp_vc` with a `credentialStatus` is rejected, because Credo can't check it yet. With the default `documentLoader` the verifier only accepts credentials and presentations whose JSON-LD contexts are bundled with Credo. A custom `documentLoader` on the `JsonLdModule` turns this check off, so it has to refuse a context it has no local copy of. `defaultDocumentLoader` with `additionalContexts` does not do that, it fetches every other context. AnonCreds credentials in the W3C representation are not presented as `ldp_vc`.

`DidCommProofFormatService.processRequest` now takes `DidCommProofFormatProcessRequestOptions`, which adds a required `requestMessage`. Custom proof protocols that call `processRequest` on a format service must pass the request message.
