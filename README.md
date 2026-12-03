# UChat

UChat is a privacy focused chat and public wall application.

## Features

- User chosen private login usernames and passwords.
- Argon2id password hashing for new accounts.
- Random public display names that do not expose login usernames.
- Hashed session tokens and HttpOnly cookies.
- Public wall posts that expire after 24 hours.
- Public name search and one to one conversations.
- Browser side AES 256 GCM message encryption.
- RSA OAEP device keys and encrypted conversation key envelopes.
- Live message delivery, message history, and read receipts.

## Run locally

1. Install Node.js 20 or newer.
2. Run `npm install`.
3. Copy `.env.example` to `.env`.
4. Run `npm start`.
5. Open `http://localhost:3000`.

Set `DATABASE` to an absolute SQLite database path when needed. Set `NODE_ENV=production` behind HTTPS so session cookies use the Secure flag. Browser cryptography requires a secure context, which includes localhost and HTTPS origins.

## Automated security assessment

Run `npm install` followed by `npm run security:test`. The suite starts UChat against a fresh temporary SQLite database and exercises authentication, session invalidation, origin enforcement, authorization boundaries, direct conversation privacy, device key registration, immutable key envelopes, encrypted message handling, and AES GCM and RSA OAEP tamper checks. It does not contact or attack a production server and does not modify the normal application database.

The suite is a regression and security testing baseline, not proof that the application is secure. It does not replace protocol review, dependency auditing, penetration testing, browser testing, or an independent cryptographic assessment.

## Messaging API

All messaging endpoints require an authenticated session.

- `GET /api/users/search?q=user_ab12` searches public names.
- `POST /api/conversations` with `{ "publicName": "user_ab12..." }` creates or returns a direct conversation.
- `GET /api/conversations` lists conversations.
- `GET /api/conversations/:id/messages` loads encrypted message records. Supports `before` and `limit`.
- `POST /api/conversations/:id/messages` stores a payload containing `ciphertext`, `nonce`, and `protocolVersion`.
- `POST /api/conversations/:id/receipts` records delivery or read receipts.
- `PUT /api/keys/me` registers the browser public key once.
- `GET /api/keys/:publicName` retrieves a contact's public key.
- `GET /api/conversations/:id/key-envelope` retrieves the signed in member's wrapped conversation key.
- `PUT /api/conversations/:id/key-envelopes` initializes both member envelopes once.

Socket.IO authenticates using the session cookie. Clients receive `message:new` and `message:receipt` events. Authorized clients can join a conversation room with `conversation:join`.

## Security hardening

State changing browser requests require an Origin header matching the configured `APP_ORIGIN`. Set this to the exact public HTTPS origin in production. Socket connections require an allowed origin and are rate limited. Message sending, public name search, conversation creation, and key operations have independent rate limits. Message nonces and RSA key envelopes are length checked, RSA encryption keys must be at least 3072 bits, and only the current legacy message format is accepted. Legacy plaintext passwords are upgraded to Argon2id hashes at startup and are no longer accepted directly by the login handler. Logging out revokes the current session and disconnects its active sockets.

## Encryption limitations

The current AES 256 GCM and RSA OAEP design remains an early encryption prototype, not a reviewed cryptographic protocol or a security audited messenger. The hardening above improves server controls but does not add forward secrecy or post compromise security. Message bodies are encrypted in the browser with AES 256 GCM. A random conversation key is wrapped for each member using RSA OAEP. The private device key is stored in IndexedDB and is not uploaded to the server.

Public keys are served by the same server and fingerprints are not verified automatically. A malicious server could substitute keys. Compare the displayed fingerprint with your contact through a separate trusted channel before relying on the identity of a key.

The implementation supports one browser device per account. Clearing browser data or changing devices can permanently lose access to existing conversation keys. There is no recovery, multi device sync, forward secrecy, key rotation, attachment encryption, or independent security audit. Do not treat this prototype as suitable for highly sensitive conversations.
