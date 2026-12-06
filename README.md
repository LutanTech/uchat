# UChat

UChat is a privacy focused chat and public wall application.

## Features

- User chosen private login usernames and passwords.
- Argon2id password hashing for new accounts.
- Random public display names that do not expose login usernames.
- Hashed session tokens and HttpOnly cookies.
- Public wall posts that expire after 24 hours.
- Public name search and one to one conversations.
- Signal Protocol SDK client for new direct messages.
- Self hosted encrypted envelope relay backed by SQLite and Socket.IO.
- Browser local encrypted message history.
- Legacy RSA and AES messages remain readable on the original browser when their old key is available.

## Requirements and local run

Use Node.js 22.18 or newer.

1. Run `npm install`. The postinstall script builds `public/e2ee.js`.
2. Copy `.env.example` to `.env`.
3. Copy the values from `.env.example` and set `APP_ORIGIN` to the exact origin used by the browser. Replace the admin password placeholder with a random secret of at least 24 characters.
4. Run `npm start`.
5. Open the configured local origin.

The example environment uses `NODE_ENV=development`, `APP_ORIGIN=http://localhost:3000`, `DATABASE=./data/uchat.db` and `TRUST_PROXY=0`. For production, set `NODE_ENV=production`, use the exact HTTPS origin in `APP_ORIGIN`, use an absolute SQLite path, and set `TRUST_PROXY=1` only behind one trusted reverse proxy. Browser cryptography and IndexedDB require a secure context, which includes localhost and HTTPS origins.

Run `npm test` to build the browser client, check JavaScript syntax and exercise the SQLite E2EE schema and authenticated relay endpoints.

## New message encryption

New direct messages use `@open-e2ee/signal-protocol-sdk` with an application owned relay adapter. The SDK and its MIT or Apache licensed dependencies run in the browser. The relay is part of this application and uses the existing Express server, SQLite database and authenticated Socket.IO connection. No hosted relay, payment method or external message service is required.

The relay stores public identity material, public prekeys and encrypted envelopes. It does not receive message plaintext or private identity keys. One time EC and KEM prekeys are consumed in one SQLite delete statement. Envelope delivery is acknowledged by the receiving client. Pending envelopes expire after seven days, or five minutes for ephemeral delivery.

New message content is stored in the browser's IndexedDB using a non extractable AES GCM key. This is local storage protection, not a replacement for the Signal session encryption. Browser storage can be lost, and same origin script compromise can access plaintext while the application is running.

The current adapter permits one registered browser device per account. Secure device linking, group messaging, attachments, backup and recovery are not implemented. The browser protocol store is bound to the first UChat account used in that browser profile to prevent cross account key reuse.

## Legacy message compatibility

Existing messages using `uchat-aesgcm-v1` remain in the legacy message tables. They are not converted or deleted. The original browser's private RSA key is required to open them. New messages use the Signal relay and are not written to the legacy message tables. The old message endpoints remain available for reading legacy history and receipts.

Do not delete the old `uchat-vault` IndexedDB database if legacy messages must remain accessible. Losing the old private key can permanently make those messages unreadable.

## Security boundaries

The relay authenticates every operation with the existing UChat session. Device and key writes are bound to the authenticated protocol identity. The relay checks declared recipient device sets, registration IDs and per device send timestamps. Message ciphertext is opaque to the server.

This is not an independently audited messenger. The SDK is an independent Signal Protocol implementation, not the official Signal Messenger client library. A compromised browser, malicious same origin JavaScript, compromised hosting account or malicious application update can expose message plaintext or use local keys. The chat UI displays the Signal safety number after a session is established and lets the user confirm the exact displayed value. Users must compare the number through a separate trusted channel before confirming. The application does not currently publish or pin a key transparency log. Do not use this prototype for highly sensitive communications until an independent security review is completed.

## Deployment

Keep this branch separate from the live deployment until CI passes and two real accounts have completed a browser to browser test on the intended cPanel host. On cPanel, install dependencies from the application directory so the postinstall build creates `public/e2ee.js`. Set `APP_ORIGIN` to the exact HTTPS origin, restart the Node application and verify `/api/health` before testing sign in and messaging.
