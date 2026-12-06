# UChat privacy reset

This reset is destructive and applies to your local development installation. It removes every account, session, conversation, message, post, reply, block, encryption identity, prekey, and attachment reference in the selected local database. Existing users must register again. UChat has not been deployed to cPanel.

## Before resetting

1. Stop the Node.js application.
2. Confirm the database path. The default is `uchat.db` in the repository root. If the `DATABASE` environment variable is set, that exact path is used instead.
3. Make a backup only if you need to retain anything. A backup also retains the old account and relationship data.

## Local Windows reset

Run these commands from the UChat repository root after stopping the server:

```powershell
$db = if ($env:DATABASE) { $env:DATABASE } else { Join-Path (Get-Location) "uchat.db" }
Remove-Item $db -Force -ErrorAction SilentlyContinue
Remove-Item "$db-wal","$db-shm" -Force -ErrorAction SilentlyContinue
if (Test-Path ".\uploads") {
  Get-ChildItem ".\uploads" -File | Where-Object { $_.Name -ne ".htaccess" } | Remove-Item -Force
}
```

If you use a `.env` file with a DATABASE value, set that path in the PowerShell variable before running the commands, or delete the configured file manually.

## Browser reset (local development)

After the server is running, clear site data for the UChat origin on each test browser. This clears old IndexedDB encryption stores and local settings that belong to the deleted accounts. Do this only when you accept losing access to the old local encryption keys.

Then register fresh accounts and establish new conversations. Verify contact fingerprints again.

## Important privacy limitation

This reset removes old records. It does not make the current single cPanel server unable to observe who is authenticated, which mailbox receives an envelope, message timing, request sizes, or the connecting IP address. The current schema still links login accounts, public aliases, devices, and message routing. Operator blindness requires anonymous authorization and independently operated ingress and mailbox relays. Do not describe the current deployment as anonymous or operator blind.
