# UChat

UChat is a privacy focused chat and public wall application.

## Current foundation

* User chosen login usernames and passwords.
* Argon2id password hashing for new accounts.
* Random public display names that do not reveal login usernames.
* Database backed sessions with hashed session tokens and HttpOnly cookies.
* Public wall posts that expire after 24 hours.
* Owner controlled post deletion.
* SQLite schema prepared for private conversations and encrypted message payloads.

## Run locally

1. Install Node.js 20 or newer.
2. Run `npm install`.
3. Copy `.env.example` to `.env` and set a strong secret configuration for your environment.
4. Run `npm start`.
5. Open `http://localhost:3000`.

Set `DATABASE` to an absolute SQLite database path when needed. Set `NODE_ENV=production` behind HTTPS so session cookies use the Secure flag.

## Security status

This is the initial application foundation, not a completed end to end encrypted messenger. The message schema stores ciphertext only, but the cryptographic client protocol, device key management, attachments, account recovery and independent security review still need to be implemented before private messaging is enabled.

## Messaging API

All messaging endpoints require an authenticated session. Conversations are direct one to one conversations addressed through a recipient's public name. The private login username is never used for discovery.

- `GET /api/users/search?q=user_ab12` searches public names.
- `POST /api/conversations` with `{ "publicName": "user_ab12..." }` creates or returns a direct conversation.
- `GET /api/conversations` lists the signed in user's conversations.
- `GET /api/conversations/:id/messages` loads encrypted message records. Supports `before` and `limit`.
- `POST /api/conversations/:id/messages` stores a message payload: `{ "ciphertext": "...", "nonce": "...", "protocolVersion": "..." }`.
- `POST /api/conversations/:id/receipts` accepts `{ "messageIds": ["..."], "status": "delivered" }` or `"read"`.

Socket.IO authenticates using the session cookie. Clients receive `message:new` and `message:receipt` events. A client may join an authorized conversation room with `conversation:join`.

**Encryption status:** the server stores opaque ciphertext and nonce values, but this release does not yet provide a client side encryption implementation, key exchange, device key storage, or verified end to end encryption. Do not send plaintext in the ciphertext field. The browser encryption layer must be implemented before treating private messaging as end to end encrypted.

