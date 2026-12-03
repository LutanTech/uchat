const {test,before,after}=require("node:test")
const assert=require("node:assert/strict")
const {spawn}=require("node:child_process")
const {once}=require("node:events")
const crypto=require("node:crypto")
const fs=require("node:fs")
const os=require("node:os")
const path=require("node:path")

let server,base,dir,port
const accounts=[]
const wait=ms=>new Promise(resolve=>setTimeout(resolve,ms))
async function request(route,{method="GET",body,cookie,origin}={}){
    const headers={}
    if(body!==undefined)headers["content-type"]="application/json"
    if(cookie)headers.cookie=cookie
    if(origin)headers.origin=origin
    const response=await fetch(base+route,{method,headers,body:body===undefined?undefined:JSON.stringify(body),redirect:"manual"})
    const data=await response.json().catch(()=>null)
    return {response,data,cookie:response.headers.get("set-cookie")}
}
async function register(username){
    const result=await request("/api/register",{method:"POST",body:{username,password:"CorrectHorseBatteryStaple!2026"}})
    assert.equal(result.response.status,201,JSON.stringify(result.data))
    const cookie=result.cookie?.split(";")[0]
    assert.ok(cookie,"Registration must issue a session cookie")
    const account={username,publicName:result.data.user.publicName,cookie}
    accounts.push(account)
    return account
}
async function waitForServer(){
    for(let i=0;i<80;i++){
        try{const response=await fetch(base+"/api/health");if(response.ok)return}catch{}
        await wait(100)
    }
    throw new Error("UChat test server did not start")
}

before(async()=>{
    dir=fs.mkdtempSync(path.join(os.tmpdir(),"uchat-security-"))
    port=19000+Math.floor(Math.random()*20000)
    base="http://127.0.0.1:"+port
    server=spawn(process.execPath,["index.js"],{cwd:path.resolve(__dirname,".."),env:{...process.env,NODE_ENV:"test",PORT:String(port),DATABASE:path.join(dir,"test.sqlite"),TRUST_PROXY:"0"},stdio:"ignore"})
    await waitForServer()
})
after(async()=>{
    if(server&&!server.killed){server.kill("SIGTERM");await Promise.race([once(server,"exit"),wait(1500)])}
    if(dir)fs.rmSync(dir,{recursive:true,force:true})
})

test("security headers and health endpoint",async()=>{
    const {response,data}=await request("/api/health")
    assert.equal(response.status,200)
    assert.equal(data.status,"ok")
    assert.ok(response.headers.get("x-content-type-options"))
    assert.ok(response.headers.get("content-security-policy"))
    assert.equal(response.headers.get("x-powered-by"),null)
})
test("registration validates input and protects passwords with session cookies",async()=>{
    let result=await request("/api/register",{method:"POST",body:{username:"ab",password:"short"}})
    assert.equal(result.response.status,400)
    const user=await register("security_user_a")
    assert.match(user.publicName,/^user_[a-f0-9]{10}$/)
    assert.match(user.cookie,/^uchat_session=/)
    result=await request("/api/me",{cookie:user.cookie})
    assert.equal(result.response.status,200)
    assert.equal(result.data.user.publicName,user.publicName)
    assert.match(result.response.headers.get("set-cookie")||"",/HttpOnly/i)
})
test("duplicate usernames are rejected without exposing account data",async()=>{
    const result=await request("/api/register",{method:"POST",body:{username:"SECURITY_USER_A",password:"CorrectHorseBatteryStaple!2026"}})
    assert.equal(result.response.status,409)
})
test("cross origin state changes are rejected",async()=>{
    const user=accounts[0]
    const result=await request("/api/posts",{method:"POST",cookie:user.cookie,origin:"https://attacker.invalid",body:{body:"forbidden"}})
    assert.equal(result.response.status,403)
})
test("private endpoints reject unauthenticated requests",async()=>{
    for(const route of ["/api/me","/api/conversations","/api/users/search?q=user_abc"]){
        const result=await request(route)
        assert.equal(result.response.status,401,route)
    }
})
test("logout invalidates the session",async()=>{
    const user=await register("security_logout")
    const result=await request("/api/logout",{method:"POST",cookie:user.cookie,origin:base,body:{}})
    assert.equal(result.response.status,200)
    const me=await request("/api/me",{cookie:user.cookie})
    assert.equal(me.response.status,401)
})
test("users cannot start conversations with themselves",async()=>{
    const user=accounts[0]
    const result=await request("/api/conversations",{method:"POST",cookie:user.cookie,origin:base,body:{publicName:user.publicName}})
    assert.equal(result.response.status,400)
})
test("direct conversations are private and idempotent",async()=>{
    const alice=accounts[0],bob=await register("security_user_b")
    const first=await request("/api/conversations",{method:"POST",cookie:alice.cookie,origin:base,body:{publicName:bob.publicName}})
    const second=await request("/api/conversations",{method:"POST",cookie:alice.cookie,origin:base,body:{publicName:bob.publicName}})
    assert.equal(first.response.status,200)
    assert.equal(second.data.conversation.id,first.data.conversation.id)
    const outsider=await register("security_outsider")
    const denied=await request("/api/conversations/"+first.data.conversation.id+"/messages",{cookie:outsider.cookie})
    assert.equal(denied.response.status,404)
    return {alice,bob,outsider,id:first.data.conversation.id}
})
test("device public keys are registered once and cannot be silently replaced",async()=>{
    const alice=accounts[0]
    const pair=await crypto.webcrypto.subtle.generateKey({name:"RSA-OAEP",modulusLength:3072,publicExponent:new Uint8Array([1,0,1]),hash:"SHA-256"},true,["encrypt","decrypt"])
    const publicKey=await crypto.webcrypto.subtle.exportKey("jwk",pair.publicKey)
    publicKey.alg="RSA-OAEP-256"
    let result=await request("/api/keys/me",{method:"PUT",cookie:alice.cookie,origin:base,body:{publicKey}})
    assert.equal(result.response.status,200,JSON.stringify(result.data))
    result=await request("/api/keys/me",{method:"PUT",cookie:alice.cookie,origin:base,body:{publicKey}})
    assert.equal(result.response.status,409)
})
test("key envelopes require both members and cannot be overwritten",async()=>{
    const alice=accounts[0],bob=accounts[1]
    const created=await request("/api/conversations",{method:"POST",cookie:alice.cookie,origin:base,body:{publicName:bob.publicName}})
    const id=created.data.conversation.id
    const envelopes=[{publicName:alice.publicName,envelope:Buffer.alloc(384,7).toString("base64")},{publicName:bob.publicName,envelope:Buffer.alloc(384,8).toString("base64")}]
    let result=await request("/api/conversations/"+id+"/key-envelopes",{method:"PUT",cookie:alice.cookie,origin:base,body:{envelopes}})
    assert.equal(result.response.status,200,JSON.stringify(result.data))
    result=await request("/api/conversations/"+id+"/key-envelopes",{method:"PUT",cookie:alice.cookie,origin:base,body:{envelopes}})
    assert.equal(result.response.status,409)
    const own=await request("/api/conversations/"+id+"/key-envelope",{cookie:bob.cookie})
    assert.equal(own.response.status,200)
    assert.equal(own.data.initialized,true)
    assert.equal(own.data.envelope,envelopes[1].envelope)
})
test("message API rejects malformed payloads and non members",async()=>{
    const alice=accounts[0],bob=accounts[1],outsider=accounts[2]
    const created=await request("/api/conversations",{method:"POST",cookie:alice.cookie,origin:base,body:{publicName:bob.publicName}})
    const id=created.data.conversation.id
    let result=await request("/api/conversations/"+id+"/messages",{method:"POST",cookie:alice.cookie,origin:base,body:{ciphertext:"not base64 !",nonce:"x",protocolVersion:"bad"}})
    assert.equal(result.response.status,400)
    result=await request("/api/conversations/"+id+"/messages",{method:"POST",cookie:outsider.cookie,origin:base,body:{ciphertext:"Y2lwaGVydGV4dA==",nonce:"MDEyMzQ1Njc4OTAx",protocolVersion:"uchat-aesgcm-v1"}})
    assert.equal(result.response.status,404)
})
test("valid encrypted payloads are delivered only to conversation members",async()=>{
    const alice=accounts[0],bob=accounts[1]
    const created=await request("/api/conversations",{method:"POST",cookie:alice.cookie,origin:base,body:{publicName:bob.publicName}})
    const id=created.data.conversation.id
    const payload={ciphertext:Buffer.from("opaque encrypted payload").toString("base64"),nonce:Buffer.alloc(12,3).toString("base64"),protocolVersion:"uchat-aesgcm-v1"}
    const sent=await request("/api/conversations/"+id+"/messages",{method:"POST",cookie:alice.cookie,origin:base,body:payload})
    assert.equal(sent.response.status,201,JSON.stringify(sent.data))
    assert.equal(sent.data.message.ciphertext,payload.ciphertext)
    const history=await request("/api/conversations/"+id+"/messages",{cookie:bob.cookie})
    assert.equal(history.response.status,200)
    assert.equal(history.data.messages.length,1)
    assert.equal(history.data.messages[0].ciphertext,payload.ciphertext)
    assert.equal(history.data.messages[0].is_mine,false)
})
test("cryptographic primitives reject tampering and protect wrapped keys",async()=>{
    const subtle=crypto.webcrypto.subtle
    const aes=await subtle.generateKey({name:"AES-GCM",length:256},true,["encrypt","decrypt"])
    const iv=crypto.randomBytes(12),plain=Buffer.from("private message")
    const encrypted=Buffer.from(await subtle.encrypt({name:"AES-GCM",iv},aes,plain))
    const decrypted=Buffer.from(await subtle.decrypt({name:"AES-GCM",iv},aes,encrypted))
    assert.deepEqual(decrypted,plain)
    encrypted[0]^=1
    await assert.rejects(subtle.decrypt({name:"AES-GCM",iv},aes,encrypted))
    const rsa=await subtle.generateKey({name:"RSA-OAEP",modulusLength:3072,publicExponent:new Uint8Array([1,0,1]),hash:"SHA-256"},true,["encrypt","decrypt"])
    const raw=await subtle.exportKey("raw",aes)
    const wrapped=await subtle.encrypt({name:"RSA-OAEP"},rsa.publicKey,raw)
    const unwrapped=await subtle.decrypt({name:"RSA-OAEP"},rsa.privateKey,wrapped)
    assert.deepEqual(Buffer.from(unwrapped),Buffer.from(raw))
})
