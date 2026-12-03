const sqlite3=require("sqlite3").verbose()
const fs=require("fs")
const path=require("path")
const databaseFile=path.resolve(process.env.DATABASE||path.join(__dirname,"../uchat.db"))
fs.mkdirSync(path.dirname(databaseFile),{recursive:true})
const db=new sqlite3.Database(databaseFile,error=>{
    if(error)console.error("[DB] Connection error:",error.message)
    else console.log("[DB] Connected:",databaseFile)
})
function run(sql,params=[]){
    return new Promise((resolve,reject)=>{
        db.run(sql,params,function(error){
            if(error)return reject(error)
            resolve({id:this.lastID,changes:this.changes})
        })
    })
}
function get(sql,params=[]){
    return new Promise((resolve,reject)=>db.get(sql,params,(error,row)=>error?reject(error):resolve(row)))
}
function all(sql,params=[]){
    return new Promise((resolve,reject)=>db.all(sql,params,(error,rows)=>error?reject(error):resolve(rows)))
}
async function initializeDatabase(){
    await run("PRAGMA foreign_keys=ON")
    await run("PRAGMA journal_mode=WAL")
    await run(`CREATE TABLE IF NOT EXISTS users(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT NOT NULL COLLATE NOCASE UNIQUE,
        password TEXT NOT NULL,
        public_name TEXT UNIQUE,
        settings TEXT NOT NULL DEFAULT '{}',
        created_at INTEGER NOT NULL DEFAULT(unixepoch()),
        last_login_at INTEGER NOT NULL DEFAULT(unixepoch()),
        active INTEGER NOT NULL DEFAULT 1
    )`)
    const columns=await all("PRAGMA table_info(users)")
    if(!columns.some(column=>column.name==="public_name"))await run("ALTER TABLE users ADD COLUMN public_name TEXT")
    await run("CREATE UNIQUE INDEX IF NOT EXISTS idx_users_public_name ON users(public_name)")
    await run(`CREATE TABLE IF NOT EXISTS sessions(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        token_hash TEXT NOT NULL UNIQUE,
        created_at INTEGER NOT NULL,
        expires_at INTEGER NOT NULL
    )`)
    await run("CREATE INDEX IF NOT EXISTS idx_sessions_expiry ON sessions(expires_at)")
    await run(`CREATE TABLE IF NOT EXISTS posts(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        body TEXT NOT NULL CHECK(length(body)<=1000),
        created_at INTEGER NOT NULL,
        expires_at INTEGER NOT NULL
    )`)
    await run("CREATE INDEX IF NOT EXISTS idx_posts_expiry ON posts(expires_at)")
    await run(`CREATE TABLE IF NOT EXISTS conversations(
        id TEXT PRIMARY KEY,
        created_at INTEGER NOT NULL,
        direct_key TEXT UNIQUE
    )`)
    const conversationColumns=await all("PRAGMA table_info(conversations)")
    if(!conversationColumns.some(column=>column.name==="direct_key"))await run("ALTER TABLE conversations ADD COLUMN direct_key TEXT")
    await run("CREATE UNIQUE INDEX IF NOT EXISTS idx_conversations_direct_key ON conversations(direct_key)")
    await run(`CREATE TABLE IF NOT EXISTS conversation_members(
        conversation_id TEXT NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
        user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        joined_at INTEGER NOT NULL,
        PRIMARY KEY(conversation_id,user_id)
    )`)
    await run(`CREATE TABLE IF NOT EXISTS messages(
        id TEXT PRIMARY KEY,
        conversation_id TEXT NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
        sender_id INTEGER NOT NULL REFERENCES users(id),
        ciphertext TEXT NOT NULL,
        nonce TEXT NOT NULL,
        protocol_version TEXT NOT NULL,
        created_at INTEGER NOT NULL,
        delivered_at INTEGER,
        read_at INTEGER
    )`)
    await run("CREATE INDEX IF NOT EXISTS idx_messages_conversation ON messages(conversation_id,created_at)")
    await run(`CREATE TABLE IF NOT EXISTS chat_messages(
        id TEXT PRIMARY KEY,
        conversation_id TEXT NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
        sender_id INTEGER NOT NULL REFERENCES users(id),
        ciphertext TEXT NOT NULL,
        nonce TEXT NOT NULL,
        protocol_version TEXT NOT NULL,
        created_at INTEGER NOT NULL,
        delivered_at INTEGER,
        read_at INTEGER
    )`)
    await run("CREATE INDEX IF NOT EXISTS idx_chat_messages_history ON chat_messages(conversation_id,created_at DESC)")
    await run("CREATE INDEX IF NOT EXISTS idx_chat_messages_sender ON chat_messages(sender_id,created_at)")
    await run(`CREATE TABLE IF NOT EXISTS user_keys(user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,public_jwk TEXT NOT NULL,updated_at INTEGER NOT NULL)`)
    await run(`CREATE TABLE IF NOT EXISTS conversation_keys(conversation_id TEXT NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,envelope TEXT NOT NULL,updated_at INTEGER NOT NULL,PRIMARY KEY(conversation_id,user_id))`)
    console.log("[DB] Schema ready")
}
module.exports={db,run,get,all,initializeDatabase}