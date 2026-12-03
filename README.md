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
