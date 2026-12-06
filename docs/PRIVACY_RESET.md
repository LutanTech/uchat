# UChat privacy reset

This reset is destructive. It removes every account, session, conversation, message, block, encryption identity, prekey, and attachment reference stored by this installation. Existing users must register again.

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

## cPanel reset

1. Stop the Node.js application in cPanel.
2. Open the repository folder in File Manager.
3. Delete `uchat.db`, `uchat.db-wal`, and `uchat.db-shm`. If the application has a `DATABASE` environment variable, delete the configured database file and its WAL and SHM sidecar files instead.
4. Open the private `uploads` folder and delete its contents, keeping `.htaccess`.
5. Start the Node.js application. Startup creates a fresh SQLite database using the new schema.

## Browser reset

After the server is running, clear site data for the UChat origin on each test browser. This clears old IndexedDB encryption stores and local settings that belong to the deleted accounts. Do this only when you accept losing access to the old local encryption keys.

Then register fresh accounts and establish new conversations. Verify contact fingerprints again.

## Important privacy limitation

This reset removes old records. It does not make the current single cPanel server unable to observe who is authenticated, which mailbox receives an envelope, message timing, request sizes, or the connecting IP address. The current schema still links login accounts, public aliases, devices, and message routing. Operator blindness requires anonymous authorization and independently operated ingress and mailbox relays. Do not describe the current deployment as anonymous or operator blind.
