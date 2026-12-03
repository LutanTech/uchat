const test=require("node:test")
const assert=require("node:assert/strict")
const fs=require("node:fs")
const os=require("node:os")
const path=require("node:path")

const directory=fs.mkdtempSync(path.join(os.tmpdir(),"uchat-e2ee-"))
process.env.DATABASE=path.join(directory,"test.db")
const {db,run,get,all,initializeDatabase}=require("../lib/database")

test("E2EE schema supports device fanout, stable retries and identity rotation",async()=>{
    try{
        await initializeDatabase()
        const ids=[1,2,3].map(()=>require("crypto").randomUUID())
        for(let i=0;i<3;i++)await run("INSERT INTO users(username,password,public_name,protocol_id) VALUES(?,?,?,?)",["test"+i,"hash","user_"+i,ids[i]])
        await run("INSERT INTO e2ee_devices(user_id,device_id,registration_id,created_at,last_seen_at,enabled,registered) VALUES(1,1,101,1,1,1,1),(2,1,201,1,1,1,1),(2,2,202,1,1,1,1)")
        const clientMessageId=require("crypto").randomUUID()
        const values=[
            ["m1",2,1,1,1,clientMessageId,"AQ==","ciphertext",1000,1000,"user-visible",null,null,null,1000,604801000],
            ["m2",2,2,1,1,clientMessageId,"AQ==","ciphertext",1000,1000,"user-visible",null,null,null,1000,604801000]
        ]
        for(const row of values)await run("INSERT INTO e2ee_envelopes(id,target_user_id,target_device_id,sender_user_id,sender_device_id,client_message_id,ciphertext,message_type,timestamp,operation_epoch_ms,delivery_class,content_hint,content_kind,declared_device_ids,created_at,expires_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",row)
        assert.equal((await get("SELECT COUNT(*) AS count FROM e2ee_envelopes WHERE client_message_id=?",[clientMessageId])).count,2)
        const duplicate=await run("INSERT OR IGNORE INTO e2ee_envelopes(id,target_user_id,target_device_id,sender_user_id,sender_device_id,client_message_id,ciphertext,message_type,timestamp,operation_epoch_ms,delivery_class,created_at,expires_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",["m3",2,1,1,1,clientMessageId,"AQ==","ciphertext",1000,1000,"user-visible",1000,604801000])
        assert.equal(duplicate.changes,0)
        const timestamp=await run("INSERT OR IGNORE INTO e2ee_send_timestamps(sender_user_id,sender_device_id,timestamp,client_message_id,created_at) VALUES(1,1,1000,?,1000)",[clientMessageId])
        assert.equal(timestamp.changes,1)
        const reused=await run("INSERT OR IGNORE INTO e2ee_send_timestamps(sender_user_id,sender_device_id,timestamp,client_message_id,created_at) VALUES(1,1,1000,?,1001)",[require("crypto").randomUUID()])
        assert.equal(reused.changes,0)
        const stamp=Date.now()
        for(const [type,id] of [["ecPreKey",10],["ecPreKey",11],["kemOneTimePreKey",20],["kemOneTimePreKey",21]])await run("INSERT INTO e2ee_prekeys(user_id,device_id,identity_type,key_type,key_id,public_key,signature,created_at,expires_at) VALUES(1,1,'aci',?,?, 'AQ==',NULL,?,?)",[type,id,stamp,stamp+86400000])
        const consumeSql="DELETE FROM e2ee_prekeys WHERE rowid IN (SELECT (SELECT p.rowid FROM e2ee_prekeys p WHERE p.user_id=? AND p.device_id=? AND p.identity_type=? AND p.key_type=t.key_type AND p.expires_at>? ORDER BY p.key_id LIMIT 1) FROM (SELECT 'ecPreKey' AS key_type UNION ALL SELECT 'kemOneTimePreKey') t) RETURNING key_type,key_id"
        const firstBatch=await all(consumeSql,[1,1,"aci",stamp])
        const secondBatch=await all(consumeSql,[1,1,"aci",stamp])
        assert.equal(firstBatch.length,2)
        assert.equal(secondBatch.length,2)
        assert.notEqual(firstBatch.find(key=>key.key_type==="ecPreKey").key_id,secondBatch.find(key=>key.key_type==="ecPreKey").key_id)
        assert.notEqual(firstBatch.find(key=>key.key_type==="kemOneTimePreKey").key_id,secondBatch.find(key=>key.key_type==="kemOneTimePreKey").key_id)
        await run("INSERT INTO e2ee_identities(user_id,identity_type,identity_json,created_at,updated_at) VALUES(1,'aci','{}',1,1)")
        await run("INSERT INTO e2ee_prekeys(user_id,device_id,identity_type,key_type,key_id,public_key,created_at,expires_at) VALUES(1,1,'aci','ecPreKey',1,'AQ==',1,9999999999999)")
        await run("UPDATE e2ee_identities SET identity_json='{\"version\":1}',updated_at=2 WHERE user_id=1 AND identity_type='aci'")
        assert.equal((await get("SELECT COUNT(*) AS count FROM e2ee_prekeys WHERE user_id=1")).count,0)
    }finally{
        await new Promise(resolve=>db.close(resolve))
        fs.rmSync(directory,{recursive:true,force:true})
    }
})
