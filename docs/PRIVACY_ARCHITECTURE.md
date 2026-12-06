# UChat Privacy Architecture

Status: target architecture and migration plan
Branch: uchat-e2ee-migration

## Security objective

UChat should reveal as little as practical about account identity and communication relationships. Other users must not learn another user's real identity, network address, device details, or activity beyond information deliberately disclosed to them. The service operator should not have access to message plaintext, contact lists, or a durable readable map of who communicates with whom.

This is a threat reduction objective, not a promise of absolute anonymity. A conventional HTTPS server receives the connecting IP address and sees request timing, sizes, and destination paths. A server that routes messages can also observe routing metadata unless the routing design deliberately separates and obscures it. Hosting providers may retain web server, firewall, DNS, and account access logs outside this application.

## Current implementation: privacy gaps

The current application does not meet the operator blindness objective:

- Registration stores a login username, an Argon2 password hash, a public username, and a stable protocol ID in the same users table.
- Session records link a user row to long lived authenticated sessions.
- Conversations and membership rows explicitly map both account IDs to a conversation ID.
- The message relay stores sender ID, target ID, device IDs, message timestamps, delivery class, content hints, and encrypted envelopes.
- The conventional messaging API stores conversation membership, sender IDs, timestamps, read and delivery receipts, and ciphertext.
- Prekey and device APIs resolve stable account and device identifiers.
- Public wall posts and replies are stored as plaintext with author IDs.
- File records associate uploads with a conversation, uploader account, size, digest, and creation time.
- The admin API can enumerate accounts and account metadata.
- The hosting provider and reverse proxy may independently retain connection metadata.

E2EE protects message contents in transit and at rest when correctly implemented. It does not hide this metadata from the current server.

## Implemented application hardening on this branch

The application keeps the community features while reducing unnecessary private messaging metadata:

- Public posts remain available to signed in users and expire after 24 hours.
- Public replies remain visible to signed in users. They are ordinary server stored text and are not end to end encrypted.
- Private replies to a post open a direct conversation and are sent through the existing end to end encrypted messaging flow.
- Notifications are retained for replies to a user's posts. They are visible only to the account receiving them.
- Users can block and unblock other users. Admins can separately block an account globally, immediately revoke its sessions, remove queued envelopes, and restore access later.
- The admin console is restricted by a separate password configured through `UCHAT_ADMIN_PASSWORD`.
- Read and delivery receipts remain removed. Unread counts are private to the receiving account and do not tell the sender when a message was read.
- The typing indicator remains an in memory Socket.IO event and is not written to SQLite.
- Device last seen timestamps and persistent account creation and last login timestamps are not part of the fresh schema.
- JPEG, PNG, and WebP images are reencoded in the browser before encryption to strip common embedded image metadata. This is best effort and does not cover GIF, video, audio, or document metadata.
- Attachment records retain only the opaque file ID, conversation ID, storage name, and byte size.
- Private API responses are marked no store and private. Login usernames are not returned by authenticated account or login API responses.
- Messages are displayed oldest to newest. New messages use the sender's encrypted send timestamp so multiple messages sent within the same second keep their actual order across devices.

The fresh schema includes posts, public replies, and reply notifications. Existing SQLite files are not destructively rewritten. The application is currently being developed locally; the reset instructions in [PRIVACY_RESET.md](PRIVACY_RESET.md) apply to the local database only.

These changes reduce information disclosed to other users and reduce some server retained metadata. They do **not** provide operator blindness. The server still links login accounts to public aliases and protocol identities, stores conversation membership, and stores sender and recipient account and device IDs for queued E2EE envelopes. The ordinary origin also receives connection IP addresses and can correlate request timing. A database reset does not change these architectural facts.

## Target architecture

### 1. Separate identity from delivery

- Generate a random account secret in the client. Never use a login username, email, phone number, or public handle as a cryptographic identity.
- Derive opaque mailbox identifiers from the account secret using a keyed derivation function.
- Make public handles optional discovery aliases. They must not be used as protocol IDs, mailbox IDs, database primary keys, or authentication credentials.
- Replace username and password authentication with unlinkable, short lived authorization tokens issued using a blind signature protocol. The server should validate tokens without learning which account obtained them.
- Keep account recovery under user control using a recovery phrase or encrypted backup. The service must not be able to reset an identity or recover private keys.

Blind tokens alone do not hide IP addresses. Issuance and redemption must be separated by an anonymity network or independent issuer and relay.

### 2. Make message routing unlinkable

- Remove the server side conversation membership graph.
- Use client generated recipient mailbox addresses and opaque encrypted envelopes.
- Separate message submission from mailbox retrieval. The ingress service must not learn the destination mailbox and the mailbox service must not learn the sender network address.
- Use independently operated relays, batching, delayed forwarding, and fixed size padded envelopes to reduce timing and size correlation.
- Do not expose sender IDs, recipient IDs, device IDs, or conversation IDs in client visible relay events.
- Do not implement online status, last seen, typing indicators, read receipts, or per user delivery receipts.
- Use coarse expiry windows and automatic deletion for queued ciphertext. Avoid retaining exact delivery timestamps.

A single application server cannot provide this separation by itself. At minimum, independent ingress and mailbox services are required. Stronger protection requires an anonymity network and traffic shaping.

### 3. Keep cryptographic identity client side

- Keep Signal identity private keys and ratchet state on the user's device.
- Use end to end authenticated encryption for every message and attachment.
- Verify contact fingerprints through an out of band channel or QR exchange. Trust on first use is vulnerable to a malicious first contact.
- Treat key changes as a security event. Never silently accept a replacement identity.
- Encrypt local message history with a device protected key. Offer optional user controlled encrypted backups.
- Never enable co located content recovery merely to suppress the SDK warning. A key stored beside the encrypted data does not protect against an attacker who obtains both.

### 4. Remove identifying application features

- Remove the public wall, public replies, public activity feed, and notifications that reveal another user's actions. These features inherently publish relationship and timing information.
- Remove profile fields beyond a user selected alias and optional avatar.
- Strip EXIF, GPS, document author, device, and other identifying metadata from attachments before encryption.
- Do not expose internal database IDs, protocol IDs, device IDs, IP addresses, or account creation times in APIs or the interface.
- Do not expose account search by private login name. Contact exchange should use invite links or QR codes with high entropy secrets.

### 5. Minimize server retention and observability

- Store only opaque mailbox IDs, encrypted envelopes, and the minimum abuse prevention state required.
- Use short queue expiry, automatic deletion, and no long lived message delivery history.
- Disable request body logging, access analytics, third party scripts, and external telemetry.
- Configure the web server, reverse proxy, CDN, hosting provider, backups, and crash reporting to minimize or disable access logs where contractually and technically possible.
- Do not log authentication tokens, cookies, message payloads, public keys, mailbox IDs, IP addresses, or full request URLs.
- Use aggregate abuse controls that do not create a permanent per user activity profile.
- Keep admin access limited to service health and aggregate operational metrics. An admin interface that lists accounts is incompatible with operator blindness.

Application changes cannot erase logs already retained by the hosting provider or change the provider's own retention policy.

## Deployment constraint

The current deployment is Node.js and SQLite on shared cPanel hosting. That environment is not sufficient to provide strong operator blindness:

- The hosting operator controls the web server and may access application files, database files, process memory, and server logs.
- The origin receives the user's IP address unless the user connects through an anonymity network.
- A single origin can correlate requests by session, timing, and network metadata.
- cPanel does not provide the independently operated ingress and mailbox relays required by the target design.

A Tor onion service or a separately operated anonymity relay would require infrastructure outside the current shared hosting account. A browser client connecting directly to the ordinary HTTPS origin cannot hide its IP from that origin.

## Migration plan

This must be implemented as staged protocol work, not as a cosmetic UI change.

1. **Privacy inventory and containment:** document every API field and database relation that exposes identity or activity. Remove plaintext public wall features and user visible activity leakage. Disable unnecessary receipts and presence.
2. **Cryptographic identity migration:** introduce client generated account secrets, opaque contact identifiers, QR based contact exchange, and user controlled recovery. Preserve existing accounts only as legacy identities until users migrate.
3. **Anonymous authorization:** implement blind signed short lived tokens with separated issuance and redemption. Do not claim unlinkability while both happen on the same origin with correlatable IP and timing.
4. **Unlinkable relay:** deploy separately operated ingress and mailbox services with batching, padding, delayed forwarding, and strict retention. Remove sender and recipient identity columns from the message queue.
5. **Attachment privacy:** move encrypted attachments to opaque object storage, strip local metadata before encryption, pad sizes, and avoid linking uploader identity to stored objects.
6. **Independent review:** commission protocol review, abuse case review, and external penetration testing before advertising anonymity.

## Compatibility and rollout

The existing account, conversation, contact, and message schema is not compatible with the target model. Do not silently reinterpret current identifiers or delete existing data as part of a migration. Build a versioned protocol, migrate through explicit user opt in, and retain a clearly marked legacy mode only for the transition period.

Do not advertise UChat as anonymous or operator blind until the relay separation, anonymous authorization, deployment controls, and independent review are complete.
