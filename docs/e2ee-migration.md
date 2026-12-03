# UChat end to end encryption migration

## Deployment boundary

UChat remains entirely on the existing cPanel deployment. Express, Socket.IO and SQLite remain the application and relay infrastructure. No Matrix homeserver, VPS or third party message relay is required.

The browser owns protocol identities, private keys, prekeys, session state and plaintext. The cPanel application authenticates accounts, authorizes device operations, publishes public key material, consumes one time prekeys atomically and stores and delivers opaque encrypted envelopes.

## Current implementation

The existing `uchat-aesgcm-v1` protocol uses one permanent AES 256 GCM key per conversation, wrapped to browser RSA OAEP keys. It has no forward secrecy, post compromise security, dependable identity verification, multi device support or safe key recovery. It must not be described as production grade end to end encryption.

Existing message rows must remain intact during migration. The new protocol must use a distinct protocol identifier and separate storage records. Old ciphertext cannot be converted into the new protocol without the old browser keys and a deliberate client side migration. Never delete legacy messages or keys as part of a schema migration.

## Candidate protocol evaluation

The current candidate is `@open-e2ee/signal-protocol-sdk`, a browser and Node TypeScript implementation with PQXDH, Double Ratchet and ML KEM Braid ratcheting. Its browser IndexedDB store and custom relay interface appear compatible with a cPanel hosted browser client and Express relay.

This is an independent implementation, not Signal's official library and not wire compatible with Signal Messenger. Repository documentation does not establish an independent cryptographic audit. Its security policy and release documentation must be reconciled against the exact package version before adoption. Do not claim that the candidate is audited or independently verified.

Official project references:
- https://github.com/open-e2ee/signal-protocol-js
- https://docs.open-e2ee.dev/start/browser
- https://docs.open-e2ee.dev/start/choosing-adapters
- https://docs.open-e2ee.dev/reference/adapters
- https://docs.open-e2ee.dev/build/relay-and-prekeys

## Non negotiable relay requirements

1. Every relay endpoint requires the existing authenticated UChat session.
2. A user can publish or rotate only their own account identity and device records.
3. Public identity material is readable, but changes are visible and require explicit contact trust decisions.
4. Device identifiers are allocated by the server, never trusted from a client.
5. One time EC and KEM prekeys are consumed exactly once using an atomic SQLite transaction. A read followed by a separate delete is forbidden.
6. Envelopes are stored durably with stable client message identifiers and delivered until acknowledged. Replays are idempotent.
7. Message bodies, private keys, session state and plaintext never enter the server database or logs.
8. Rate limits, payload limits, authorization checks and audit safe operational logs apply to every relay operation.
9. The browser must verify identity changes and expose safety number comparison. A server supplied key alone is not proof of identity.
10. The client must fail closed if protocol state, identity trust or required post quantum operations fail.

## Migration sequence

1. Pin and review one exact SDK release, license, source, security policy, protocol profile and published test vectors. Obtain independent cryptographic review before making production security claims.
2. Build a disposable two browser integration harness using the exact browser IndexedDB store and the current cPanel Node version.
3. Implement the minimal authenticated relay adapter in Express and SQLite. Add schema migrations for accounts, devices, public identity records, signed prekeys, one time prekeys and encrypted envelopes.
4. Verify concurrent one time prekey consumption, replay handling, authorization boundaries, identity substitution detection, offline delivery, browser restarts and storage loss.
5. Integrate the browser SDK behind a new protocol version. Keep legacy message history read only and decrypt it only with the original legacy keys.
6. Run the standalone external auditor against an explicitly authorized staging deployment and add protocol specific adversarial tests outside the production application.
7. Enable new encryption only after independent review and successful deployment testing. No automatic fallback to the legacy protocol is allowed.

## Browser threat model

Browser end to end encryption protects message content from a relay that stores and forwards ciphertext, assuming the shipped client code and endpoint devices are trustworthy. It does not protect against malicious JavaScript delivered by the same website origin, XSS, compromised browser extensions, malware, screenshots or an unlocked device. A restrictive CSP, dependency pinning, minimal third party scripts, output encoding and origin security are mandatory.

## Deployment constraints

The implementation must work with Node.js 22 on cPanel, SQLite and static browser assets. No Docker, PostgreSQL, background daemon or separate server may be required. Browser SDK bundles and WebAssembly assets, if any, must be built before deployment and served from the same HTTPS origin. The application CSP must be adjusted only to the exact requirements of the selected browser store.
