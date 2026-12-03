const test=require("node:test")
const assert=require("node:assert/strict")
const fs=require("node:fs")
const os=require("node:os")
const path=require("node:path")
const crypto=require("node:crypto")
const directory=fs.mkdtempSync(path.join(os.tmpdir(),"uchat-relay-"))
process.env.DATABASE=path.join(directory,"relay.db")
const express=require("express")
const {db,run,initializeDatabase}=require("../lib/database")
const {createE2EERelayRouter}=require("../lib/e2ee-relay")
const users={}
const events=[]
const requireAuth=(req,res,next)=>{const user=users[req.get("x-test-user")];if(!user)return res.status(401).json({error:"Unauthenticated"});req.user=user;next()}
const sameOrigin=(req,res,next)=>next()
const io={to:room=>({emit:(event,payload)=>events.push({room,event,payload})})}
const app=express()
app.use(express.json({limit:"512kb"}))
app.use("/api",createE2EERelayRouter({requireAuth,io,sameOrigin}))
let server,origin,a,b,conversationId
const key=()=>Buffer.alloc(32,crypto.randomInt(1,255)).toString("base64")
async function request(user,route,method="GET",body){
    const response=await fetch(origin+route,{method,headers:{"x-test-user":user,"content-type":"application/json"},...(body===undefined?{}:{body:JSON.stringify(body)})})
    return {status:response.status,data:await response.json()}
}
async function registerDevice(user){
    const response=await request(user.username,"/api/e2ee/devices","POST",{userId:user.protocol_id,deviceType:"web"})
    assert.equal(response.status,201)
    assert.equal(response.data.deviceId,1)
    const identity={version:1,x25519PublicKey:key(),ed25519PublicKey:key()}
    const provision=await request(user.username,"/api/e2ee/identity","PUT",{userId:user.protocol_id,deviceId:1,registrationId:100+user.user_id,identity})
    assert.equal(provision.status,200)
    return identity
}
test("authenticated relay enforces ownership, consumes prekeys once and acknowledges only for the target device",async()=>{
    try{
        await initializeDatabase()
        const aid=crypto.randomUUID(),bid=crypto.randomUUID()
        const ar=await run("INSERT INTO users(username,password,public_name,protocol_id) VALUES(?,?,?,?)",["alice","hash","user_alice",aid])
        const br=await run("INSERT INTO users(username,password,public_name,protocol_id) VALUES(?,?,?,?)",["bob","hash","user_bob",bid])
        a={user_id:ar.id,username:"alice",protocol_id:aid}
        b={user_id:br.id,username:"bob",protocol_id:bid}
        users.alice=a;users.bob=b
        conversationId=crypto.randomUUID()
        await run("INSERT INTO conversations(id,created_at,direct_key) VALUES(?,?,?)",[conversationId,Date.now(),"1:2"])
        await run("INSERT INTO conversation_members(conversation_id,user_id,joined_at) VALUES(?,?,?),(?,?,?)",[conversationId,a.user_id,Date.now(),conversationId,b.user_id,Date.now()])
        server=app.listen(0)
        await new Promise(resolve=>server.once("listening",resolve))
        origin="http://127.0.0.1:"+server.address().port
        const denied=await request("alice","/api/e2ee/devices","POST",{userId:bid,deviceType:"web"})
        assert.equal(denied.status,403)
        await registerDevice(a)
        await registerDevice(b)
        const stamp=Date.now(),publicKey=key()
        const uploaded=await request("bob","/api/e2ee/prekeys","PUT",{userId:bid,deviceId:1,keys:[
            {type:"ecSignedPreKey",keyId:1,publicKey,signature:"AQ=="},
            {type:"kemLastResortPreKey",keyId:2,publicKey,signature:"AQ=="},
            {type:"ecPreKey",keyId:3,publicKey},
            {type:"kemOneTimePreKey",keyId:4,publicKey,signature:"AQ=="}
        ]})
        assert.equal(uploaded.status,200)
        const first=await request("alice",`/api/e2ee/prekeys/${bid}/1`)
        assert.equal(first.status,200)
        assert.ok(first.data.bundle.ecOneTimePreKey)
        assert.ok(first.data.bundle.kemOneTimePreKey)
        const second=await request("alice",`/api/e2ee/prekeys/${bid}/1`)
        assert.equal(second.status,200)
        assert.equal(second.data.bundle.ecOneTimePreKey,null)
        assert.equal(second.data.bundle.kemOneTimePreKey,null)
        assert.ok(second.data.bundle.kemLastResortPreKey)
        const message={targetUserId:bid,senderUserId:aid,targetDeviceId:1,senderDeviceId:1,ciphertext:"AQIDBA==",messageType:"ciphertext",timestamp:stamp,operationEpochMilliseconds:stamp,deliveryClass:"user-visible",clientMessageId:crypto.randomUUID(),declaredDeviceIds:[1]}
        const sent=await request("alice","/api/e2ee/envelopes","POST",message)
        assert.equal(sent.status,201)
        assert.equal(sent.data.deviceSetChecked,true)
        const duplicate=await request("alice","/api/e2ee/envelopes","POST",message)
        assert.equal(duplicate.status,200)
        assert.equal(duplicate.data.duplicate,true)
        assert.equal(events.filter(event=>event.event==="e2ee:envelope").length,1)
        const wrongAck=await request("alice",`/api/e2ee/envelopes/${sent.data.messageId}/ack`,"POST",{deviceId:1})
        assert.equal(wrongAck.data.deleted,0)
        const ack=await request("bob",`/api/e2ee/envelopes/${sent.data.messageId}/ack`,"POST",{deviceId:1})
        assert.equal(ack.data.deleted,1)
    }finally{
        if(server)await new Promise(resolve=>server.close(resolve))
        await new Promise(resolve=>db.close(resolve))
        fs.rmSync(directory,{recursive:true,force:true})
    }
})
