require("dotenv").config()

const sqlite3 = require("sqlite3").verbose()
const fs = require("fs")
const path = require("path")

const databaseFile = path.resolve(
    process.env.DATABASE || path.join(__dirname, "../bot.db")
)

fs.mkdirSync(path.dirname(databaseFile), {
    recursive: true
})

const db = new sqlite3.Database(databaseFile, err => {
    if (err) {
        console.error("[DB] Connection error:", err)
    } else {
        console.log(`[DB] Connected: ${databaseFile}`)
    }
})

function run(sql, params = []) {
    return new Promise((resolve, reject) => {
        db.run(sql, params, function(err) {
            if (err && !String(err.message).includes('duplicate column')) {
                console.error("[DB] RUN:", err.message)
                return reject(err)
            }

            resolve({
                id: this.lastID,
                changes: this.changes
            })
        })
    })
}

function get(sql, params = []) {
    return new Promise((resolve, reject) => {
        db.get(sql, params, (err, row) => {
            if (err) {
                console.error("[DB] GET:", err.message)
                return reject(err)
            }

            resolve(row)
        })
    })
}

function all(sql, params = []) {
    return new Promise((resolve, reject) => {
        db.all(sql, params, (err, rows) => {
            if (err) {
                console.error("[DB] ALL:", err.message)
                return reject(err)
            }

            resolve(rows)
        })
    })
}



async function initializeDatabase() {

    await run(`
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT,
            password TEXT NOT NULL,
            settings TEXT DEFAULT '{}',
            created_at INTEGER DEFAULT (unixepoch()),
            last_login_at INTEGER DEFAULT (unixepoch()),
            active INTEGER NOT NULL DEFAULT 1

        )
    `)


    await run(`
            CREATE TABLE IF NOT EXISTS messages (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                sender_id TEXT,
                sender_name TEXT,
                text TEXT,
                receiver TEXT,
                conversation_key TEXT,
                media_type TEXT,
                media_path TEXT,
                mime_type TEXT,
                file_name TEXT,
                media_size INTEGER DEFAULT 0,
                is_status INTEGER DEFAULT 0,
                is_view_once INTEGER DEFAULT 0,
                avatar TEXT,
                quoted_msg_id TEXT,
                quoted_text TEXT,
                quoted_sender_id TEXT,
                quoted_sender_name TEXT,
                reaction TEXT,
                created_at INTEGER DEFAULT (unixepoch()),
                read_at INTEGER DEFAULT 0,
                status TEXT,
                media_url TEXT,
                media_key TEXT
            )
        `)

        migrations = []


    for (const sql of migrations) {
        try {
            await run(sql)
        } catch (e) {
            console.log('[DB ERROR]', e.message)
        }
    }

    console.log("[DB] Tables ready")
}

initializeDatabase().catch(err => {
    console.error("[DB] Initialization failed:", err)
})

module.exports = {
    db,
    run,
    get,
    all
}