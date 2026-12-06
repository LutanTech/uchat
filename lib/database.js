const sqlite3=require("sqlite3").verbose()
const fs=require("fs")
const path=require("path")
const crypto=require("crypto")
const databaseFile=path.resolve(process.env.DATABASE||path.join(__dirname,"../uchat.db"))
fs.mkdirSync(path.dirname(databaseFile),{recursive:true})
const db=new sqlite3.Database(databaseFile,error=>{
    if(error)console.error("[DB] Connection error:",error.message)
    else void ("[DB] Connected:",databaseFile)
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
    await run("CREATE TABLE IF NOT EXISTS app_secrets(name TEXT PRIMARY KEY,value TEXT NOT NULL)")
    await run("INSERT OR IGNORE INTO app_secrets(name,value) VALUES(?,?)",["file_signing",crypto.randomBytes(32).toString("hex")])
    await run(`CREATE TABLE IF NOT EXISTS users(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT NOT NULL COLLATE NOCASE UNIQUE,
        password TEXT NOT NULL,
        public_name TEXT UNIQUE,
        protocol_id TEXT UNIQUE,
        settings TEXT NOT NULL DEFAULT '{}',
        created_at INTEGER NOT NULL DEFAULT(unixepoch()),
        last_login_at INTEGER NOT NULL DEFAULT(unixepoch()),
        active INTEGER NOT NULL DEFAULT 1
    )`)
    const columns=await all("PRAGMA table_info(users)")
    if(!columns.some(column=>column.name==="public_name"))await run("ALTER TABLE users ADD COLUMN public_name TEXT")
    await run("CREATE UNIQUE INDEX IF NOT EXISTS idx_users_public_name ON users(public_name)")
    await run("CREATE UNIQUE INDEX IF NOT EXISTS idx_users_public_name_nocase ON users(public_name COLLATE NOCASE)")
    if(!columns.some(column=>column.name==="protocol_id"))await run("ALTER TABLE users ADD COLUMN protocol_id TEXT")
    await run("CREATE UNIQUE INDEX IF NOT EXISTS idx_users_protocol_id ON users(protocol_id)")
    const missingProtocolIds=await all("SELECT id FROM users WHERE protocol_id IS NULL OR protocol_id=''")
    for(const user of missingProtocolIds)await run("UPDATE users SET protocol_id=? WHERE id=?",[require("crypto").randomUUID(),user.id])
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
    await run(`CREATE TABLE IF NOT EXISTS e2ee_devices(
        user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        device_id INTEGER NOT NULL CHECK(device_id BETWEEN 1 AND 5),
        device_type TEXT NOT NULL DEFAULT 'web',
        encrypted_device_name TEXT,
        registration_id INTEGER,
        created_at INTEGER NOT NULL,
        last_seen_at INTEGER NOT NULL,
        enabled INTEGER NOT NULL DEFAULT 1,
        registered INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY(user_id,device_id)
    )`)
    await run(`CREATE TABLE IF NOT EXISTS e2ee_identities(
        user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        identity_type TEXT NOT NULL CHECK(identity_type IN ('aci','pni')),
        identity_json TEXT NOT NULL,
        created_at INTEGER NOT NULL,
        updated_at INTEGER NOT NULL,
        PRIMARY KEY(user_id,identity_type)
    )`)
    await run(`CREATE TABLE IF NOT EXISTS e2ee_prekeys(
        user_id INTEGER NOT NULL,
        device_id INTEGER NOT NULL,
        identity_type TEXT NOT NULL CHECK(identity_type IN ('aci','pni')),
        key_type TEXT NOT NULL CHECK(key_type IN ('ecPreKey','ecSignedPreKey','kemOneTimePreKey','kemLastResortPreKey')),
        key_id INTEGER NOT NULL,
        public_key TEXT NOT NULL,
        signature TEXT,
        created_at INTEGER NOT NULL,
        expires_at INTEGER NOT NULL,
        PRIMARY KEY(user_id,device_id,identity_type,key_type,key_id),
        FOREIGN KEY(user_id,device_id) REFERENCES e2ee_devices(user_id,device_id) ON DELETE CASCADE
    )`)
    await run("CREATE UNIQUE INDEX IF NOT EXISTS idx_e2ee_reusable_prekeys ON e2ee_prekeys(user_id,device_id,identity_type,key_type) WHERE key_type IN ('ecSignedPreKey','kemLastResortPreKey')")
    await run("CREATE INDEX IF NOT EXISTS idx_e2ee_prekey_inventory ON e2ee_prekeys(user_id,device_id,identity_type,key_type,expires_at)")
    await run("CREATE TRIGGER IF NOT EXISTS trg_e2ee_identity_rotation AFTER UPDATE OF identity_json ON e2ee_identities BEGIN DELETE FROM e2ee_prekeys WHERE user_id=NEW.user_id AND identity_type=NEW.identity_type; END")
    await run(`CREATE TABLE IF NOT EXISTS e2ee_envelopes(
        id TEXT PRIMARY KEY,
        target_user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        target_device_id INTEGER NOT NULL,
        sender_user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        sender_device_id INTEGER NOT NULL,
        client_message_id TEXT NOT NULL,
        ciphertext TEXT NOT NULL,
        message_type TEXT NOT NULL,
        timestamp INTEGER NOT NULL,
        operation_epoch_ms INTEGER NOT NULL,
        delivery_class TEXT NOT NULL,
        content_hint TEXT,
        content_kind TEXT,
        declared_device_ids TEXT,
        created_at INTEGER NOT NULL,
        expires_at INTEGER NOT NULL,
        FOREIGN KEY(target_user_id,target_device_id) REFERENCES e2ee_devices(user_id,device_id) ON DELETE CASCADE,
        FOREIGN KEY(sender_user_id,sender_device_id) REFERENCES e2ee_devices(user_id,device_id) ON DELETE CASCADE
    )`)
    const envelopeColumns=await all("PRAGMA table_info(e2ee_envelopes)")
    if(!envelopeColumns.some(column=>column.name==="operation_epoch_ms"))await run("ALTER TABLE e2ee_envelopes ADD COLUMN operation_epoch_ms INTEGER NOT NULL DEFAULT 0")
    const uniqueIndexes=await all("PRAGMA index_list(e2ee_envelopes)")
    let uniqueClientId=false
    for(const index of uniqueIndexes.filter(item=>item.unique)){
        const fields=await all("PRAGMA index_info("+JSON.stringify(index.name)+")")
        if(fields.length===1&&fields[0].name==="client_message_id")uniqueClientId=true
    }
    if(uniqueClientId){
        await run("BEGIN IMMEDIATE")
        try{
            await run("CREATE TABLE e2ee_envelopes_new(id TEXT PRIMARY KEY,target_user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,target_device_id INTEGER NOT NULL,sender_user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,sender_device_id INTEGER NOT NULL,client_message_id TEXT NOT NULL,ciphertext TEXT NOT NULL,message_type TEXT NOT NULL,timestamp INTEGER NOT NULL,operation_epoch_ms INTEGER NOT NULL,delivery_class TEXT NOT NULL,content_hint TEXT,content_kind TEXT,declared_device_ids TEXT,created_at INTEGER NOT NULL,expires_at INTEGER NOT NULL,FOREIGN KEY(target_user_id,target_device_id) REFERENCES e2ee_devices(user_id,device_id) ON DELETE CASCADE,FOREIGN KEY(sender_user_id,sender_device_id) REFERENCES e2ee_devices(user_id,device_id) ON DELETE CASCADE)")
            await run("INSERT INTO e2ee_envelopes_new SELECT id,target_user_id,target_device_id,sender_user_id,sender_device_id,client_message_id,ciphertext,message_type,timestamp,operation_epoch_ms,delivery_class,content_hint,content_kind,declared_device_ids,created_at,expires_at FROM e2ee_envelopes")
            await run("DROP TABLE e2ee_envelopes")
            await run("ALTER TABLE e2ee_envelopes_new RENAME TO e2ee_envelopes")
            await run("COMMIT")
        }catch(error){await run("ROLLBACK");throw error}
    }
    await run("DROP INDEX IF EXISTS idx_e2ee_sender_timestamp")
    await run("CREATE UNIQUE INDEX IF NOT EXISTS idx_e2ee_envelope_idempotency ON e2ee_envelopes(sender_user_id,sender_device_id,target_user_id,target_device_id,client_message_id)")
    await run("CREATE INDEX IF NOT EXISTS idx_e2ee_envelope_mailbox ON e2ee_envelopes(target_user_id,target_device_id,created_at)")
    await run("CREATE TABLE IF NOT EXISTS e2ee_send_timestamps(sender_user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,sender_device_id INTEGER NOT NULL,timestamp INTEGER NOT NULL,client_message_id TEXT NOT NULL,created_at INTEGER NOT NULL,PRIMARY KEY(sender_user_id,sender_device_id,timestamp),FOREIGN KEY(sender_user_id,sender_device_id) REFERENCES e2ee_devices(user_id,device_id) ON DELETE CASCADE)")
    await run("CREATE TABLE IF NOT EXISTS e2ee_envelope_dedup(sender_user_id INTEGER NOT NULL,sender_device_id INTEGER NOT NULL,target_user_id INTEGER NOT NULL,target_device_id INTEGER NOT NULL,client_message_id TEXT NOT NULL,envelope_id TEXT NOT NULL,server_timestamp INTEGER NOT NULL,expires_at INTEGER NOT NULL,PRIMARY KEY(sender_user_id,sender_device_id,target_user_id,target_device_id,client_message_id),FOREIGN KEY(sender_user_id,sender_device_id) REFERENCES e2ee_devices(user_id,device_id) ON DELETE CASCADE,FOREIGN KEY(target_user_id,target_device_id) REFERENCES e2ee_devices(user_id,device_id) ON DELETE CASCADE)")
    await run("CREATE INDEX IF NOT EXISTS idx_e2ee_dedup_expiry ON e2ee_envelope_dedup(expires_at)")
    await run(`CREATE TABLE IF NOT EXISTS user_blocks(blocker_user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,blocked_user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,created_at INTEGER NOT NULL,PRIMARY KEY(blocker_user_id,blocked_user_id),CHECK(blocker_user_id<>blocked_user_id))`)
    await run(`CREATE TABLE IF NOT EXISTS hidden_conversations(user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,conversation_id TEXT NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,hidden_at INTEGER NOT NULL,PRIMARY KEY(user_id,conversation_id))`)
    await run(`CREATE TABLE IF NOT EXISTS post_replies(id INTEGER PRIMARY KEY AUTOINCREMENT,post_id INTEGER NOT NULL REFERENCES posts(id) ON DELETE CASCADE,user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,body TEXT NOT NULL CHECK(length(body)<=1000),created_at INTEGER NOT NULL)`)
    await run("CREATE INDEX IF NOT EXISTS idx_post_replies_post ON post_replies(post_id,created_at)")
    await run(`CREATE TABLE IF NOT EXISTS notifications(id INTEGER PRIMARY KEY AUTOINCREMENT,user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,type TEXT NOT NULL,payload TEXT NOT NULL,created_at INTEGER NOT NULL,read_at INTEGER)`)
    await run("CREATE INDEX IF NOT EXISTS idx_notifications_user ON notifications(user_id,read_at,created_at DESC)")
    await run(`CREATE TABLE IF NOT EXISTS conversation_unread(user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,conversation_id TEXT NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,message_id TEXT NOT NULL,created_at INTEGER NOT NULL,read_at INTEGER,PRIMARY KEY(user_id,conversation_id,message_id))`)
    await run("CREATE INDEX IF NOT EXISTS idx_conversation_unread_user ON conversation_unread(user_id,read_at,created_at DESC)")
    await run(`CREATE TABLE IF NOT EXISTS e2ee_files(file_id TEXT PRIMARY KEY,conversation_id TEXT NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,uploader_user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,storage_name TEXT NOT NULL UNIQUE,byte_size INTEGER NOT NULL,sha256 TEXT NOT NULL,created_at INTEGER NOT NULL)`)
    await run("CREATE INDEX IF NOT EXISTS idx_e2ee_files_conversation ON e2ee_files(conversation_id,created_at)")
    void ("[DB] Schema ready")
}
module.exports={db,run,get,all,initializeDatabase,databaseFile}