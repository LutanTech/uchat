const express=require("express")
const crypto=require("crypto")
const {rateLimit}=require("express-rate-limit")
const {run,get,all}=require("./database")

const router=express.Router()
const sendLimit=rateLimit({windowMs:60*1000,limit:60,standardHeaders:"draft-8",legacyHeaders:false,message:{error:"You're sending messages too quickly."}})
const receiptLimit=rateLimit({windowMs:60*1000,limit:120,standardHeaders:"draft-8",legacyHeaders:false})
const now=()=>Math.floor(Date.now()/1000)
const validId=value=>typeof value==="string"&&/^[0-9a-f-]{36}$/i.test(value)
const validCiphertext=value=>typeof value==="string"&&value.length>=1&&value.length<=24000&&/^[A-Za-z0-9_+/=-]+$/.test(value)
const validNonce=value=>typeof value==="string"&&value.length>=8&&value.length<=256&&/^[A-Za-z0-9_+/=-]+$/.test(value)

function createMessagingRouter({requireAuth,io,sameOrigin}){
    router.use((req,res,next)=>["POST","PUT","DELETE"].includes(req.method)?sameOrigin(req,res,next):next())
    router.put("/keys/me",requireAuth,async(req,res,next)=>{
        try{
            const key=req.body.publicKey
            if(!key||key.kty!=="RSA"||key.alg!=="RSA-OAEP-256"||typeof key.n!=="string"||typeof key.e!=="string"||key.n.length<300||key.n.length>1200||key.e.length>16)return res.status(400).json({error:"Invalid public encryption key."})
            const saved=await run("INSERT OR IGNORE INTO user_keys(user_id,public_jwk,updated_at) VALUES(?,?,?)",[req.user.user_id,JSON.stringify(key),now()])
            if(!saved.changes)return res.status(409).json({error:"This account already has a device key. Use the original browser or restore its key before adding another device."})
            res.json({success:true})
        }catch(error){next(error)}
    })
    router.get("/keys/:publicName",requireAuth,async(req,res,next)=>{
        try{
            const user=await get("SELECT u.id,k.public_jwk FROM users u JOIN user_keys k ON k.user_id=u.id WHERE u.public_name=? AND u.active=1",[req.params.publicName])
            if(!user)return res.status(404).json({error:"User encryption key not found."})
            res.json({publicKey:JSON.parse(user.public_jwk)})
        }catch(error){next(error)}
    })
    router.get("/conversations/:id/key-envelope",requireAuth,async(req,res,next)=>{
        try{
            const member=await get("SELECT 1 FROM conversation_members WHERE conversation_id=? AND user_id=?",[req.params.id,req.user.user_id])
            if(!member)return res.status(404).json({error:"Conversation not found."})
            const row=await get("SELECT envelope FROM conversation_keys WHERE conversation_id=? AND user_id=?",[req.params.id,req.user.user_id])
            const count=await get("SELECT COUNT(*) AS count FROM conversation_keys WHERE conversation_id=?",[req.params.id])
            res.json({envelope:row?.envelope||null,initialized:count.count===2})
        }catch(error){next(error)}
    })
    router.put("/conversations/:id/key-envelopes",requireAuth,async(req,res,next)=>{
        try{
            const conversationId=req.params.id,envelopes=req.body.envelopes
            if(!validId(conversationId)||!Array.isArray(envelopes)||envelopes.length!==2||!envelopes.every(item=>item&&typeof item.publicName==="string"&&typeof item.envelope==="string"&&item.envelope.length>=100&&item.envelope.length<=4096&&/^[A-Za-z0-9_+/=-]+$/.test(item.envelope)))return res.status(400).json({error:"Invalid encrypted key envelopes."})
            const members=await all("SELECT u.id,u.public_name FROM conversation_members cm JOIN users u ON u.id=cm.user_id WHERE cm.conversation_id=?",[conversationId])
            if(!members.some(member=>member.id===req.user.user_id))return res.status(404).json({error:"Conversation not found."})
            if(members.length!==2||new Set(envelopes.map(item=>item.publicName)).size!==2)return res.status(400).json({error:"Both conversation members need a key envelope."})
            const rows=envelopes.map(item=>({target:members.find(member=>member.public_name===item.publicName),item}))
            if(rows.some(row=>!row.target))return res.status(400).json({error:"Key recipient is not a conversation member."})
            const stamp=now()
            const inserted=await run("INSERT OR IGNORE INTO conversation_keys(conversation_id,user_id,envelope,updated_at) VALUES(?,?,?,?),(?,?,?,?)",[conversationId,rows[0].target.id,rows[0].item.envelope,stamp,conversationId,rows[1].target.id,rows[1].item.envelope,stamp])
            if(inserted.changes!==2)return res.status(409).json({error:"Conversation encryption has already been initialized. Reload the conversation."})
            res.json({success:true})
        }catch(error){next(error)}
    })
    router.get("/users/search",requireAuth,async(req,res,next)=>{
        try{
            const query=String(req.query.q||"").trim().replace(/^@/,"")
            if(query.length<3)return res.json({users:[]})
            const users=await all("SELECT public_name FROM users WHERE active=1 AND id<>? AND public_name LIKE ? ESCAPE '\\' ORDER BY public_name LIMIT 20",[req.user.user_id,query.replace(/[\\%_]/g,"\\$&")+"%"])
            res.json({users:users.map(user=>({publicName:user.public_name}))})
        }catch(error){next(error)}
    })

    router.post("/conversations",requireAuth,async(req,res,next)=>{
        try{
            const publicName=String(req.body.publicName||"").trim()
            if(!/^user_[a-f0-9]{10}$/i.test(publicName))return res.status(400).json({error:"Enter a valid public username."})
            const recipient=await get("SELECT id,public_name FROM users WHERE public_name=? COLLATE NOCASE AND active=1",[publicName])
            if(!recipient)return res.status(404).json({error:"User not found."})
            if(recipient.id===req.user.user_id)return res.status(400).json({error:"You cannot start a conversation with yourself."})
            const directKey=[req.user.user_id,recipient.id].sort((a,b)=>a-b).join(":")
            let conversation=await get("SELECT id FROM conversations WHERE direct_key=?",[directKey])
            if(!conversation){
                const id=crypto.randomUUID()
                try{
                    await run("INSERT INTO conversations(id,created_at,direct_key) VALUES(?,?,?)",[id,now(),directKey])
                    await run("INSERT INTO conversation_members(conversation_id,user_id,joined_at) VALUES(?,?,?),(?,?,?)",[id,req.user.user_id,now(),id,recipient.id,now()])
                    conversation={id}
                }catch(error){
                    if(!/UNIQUE constraint failed/.test(error.message))throw error
                    conversation=await get("SELECT id FROM conversations WHERE direct_key=?",[directKey])
                    if(!conversation)throw error
                }
            }
            res.status(200).json({conversation:{id:conversation.id,recipient:{publicName:recipient.public_name}}})
        }catch(error){next(error)}
    })

    router.get("/conversations",requireAuth,async(req,res,next)=>{
        try{
            const conversations=await all(`SELECT c.id,c.created_at,
                u.public_name AS recipient_public_name,
                (SELECT m.ciphertext FROM chat_messages m WHERE m.conversation_id=c.id ORDER BY m.created_at DESC LIMIT 1) AS last_ciphertext,
                (SELECT m.protocol_version FROM chat_messages m WHERE m.conversation_id=c.id ORDER BY m.created_at DESC LIMIT 1) AS last_protocol_version,
                (SELECT m.created_at FROM chat_messages m WHERE m.conversation_id=c.id ORDER BY m.created_at DESC LIMIT 1) AS last_message_at,
                (SELECT u2.public_name FROM chat_messages m JOIN users u2 ON u2.id=m.sender_id WHERE m.conversation_id=c.id ORDER BY m.created_at DESC LIMIT 1) AS last_sender_public_name
                FROM conversations c
                JOIN conversation_members mine ON mine.conversation_id=c.id AND mine.user_id=?
                JOIN conversation_members other ON other.conversation_id=c.id AND other.user_id<>mine.user_id
                JOIN users u ON u.id=other.user_id
                ORDER BY COALESCE(last_message_at,c.created_at) DESC LIMIT 100`,[req.user.user_id])
            res.json({conversations:conversations.map(({last_ciphertext,...conversation})=>({...conversation,last_message_at:conversation.last_message_at||null,last_sender_public_name:conversation.last_sender_public_name||null}))})
        }catch(error){next(error)}
    })

    router.get("/conversations/:id/messages",requireAuth,async(req,res,next)=>{
        try{
            const id=req.params.id
            if(!validId(id))return res.status(400).json({error:"Invalid conversation."})
            const member=await get("SELECT 1 FROM conversation_members WHERE conversation_id=? AND user_id=?",[id,req.user.user_id])
            if(!member)return res.status(404).json({error:"Conversation not found."})
            const before=Number(req.query.before)||now()+1
            const limit=Math.min(100,Math.max(1,Number(req.query.limit)||50))
            const messages=await all(`SELECT m.id,m.ciphertext,m.nonce,m.protocol_version,m.created_at,m.delivered_at,m.read_at,u.public_name AS sender_public_name,m.sender_id
                FROM chat_messages m JOIN users u ON u.id=m.sender_id
                WHERE m.conversation_id=? AND m.created_at<?
                ORDER BY m.created_at DESC,m.rowid DESC LIMIT ?`,[id,before,limit])
            res.json({messages:messages.reverse().map(message=>({...message,is_mine:message.sender_id===req.user.user_id,sender_id:undefined}))})
        }catch(error){next(error)}
    })

    router.post("/conversations/:id/messages",requireAuth,sendLimit,async(req,res,next)=>{
        try{
            const conversationId=req.params.id
            if(!validId(conversationId))return res.status(400).json({error:"Invalid conversation."})
            const {ciphertext,nonce,protocolVersion}=req.body
            if(!validCiphertext(ciphertext)||!validNonce(nonce)||typeof protocolVersion!=="string"||!/^[a-zA-Z0-9._-]{1,32}$/.test(protocolVersion))return res.status(400).json({error:"Invalid encrypted message payload."})
            const members=await all("SELECT user_id FROM conversation_members WHERE conversation_id=?",[conversationId])
            if(!members.some(member=>member.user_id===req.user.user_id))return res.status(404).json({error:"Conversation not found."})
            if(members.length!==2)return res.status(409).json({error:"This messaging pipeline currently supports direct conversations only."})
            const message={id:crypto.randomUUID(),conversation_id:conversationId,sender_id:req.user.user_id,ciphertext,nonce,protocol_version:protocolVersion,created_at:now(),delivered_at:null,read_at:null}
            await run("INSERT INTO chat_messages(id,conversation_id,sender_id,ciphertext,nonce,protocol_version,created_at) VALUES(?,?,?,?,?,?,?)",[message.id,conversationId,req.user.user_id,ciphertext,nonce,protocolVersion,message.created_at])
            const sender=await get("SELECT public_name FROM users WHERE id=?",[req.user.user_id])
            const payload={id:message.id,conversation_id:conversationId,ciphertext,nonce,protocol_version:protocolVersion,created_at:message.created_at,delivered_at:null,read_at:null,sender_public_name:sender.public_name}
            for(const member of members)io.to("user:"+member.user_id).emit("message:new",{...payload,is_mine:member.user_id===req.user.user_id})
            res.status(201).json({message:{...payload,is_mine:true}})
        }catch(error){next(error)}
    })

    router.post("/conversations/:id/receipts",requireAuth,receiptLimit,async(req,res,next)=>{
        try{
            const conversationId=req.params.id
            const {messageIds,status}=req.body
            if(!validId(conversationId)||!Array.isArray(messageIds)||messageIds.length<1||messageIds.length>100||!messageIds.every(validId)||!["delivered","read"].includes(status))return res.status(400).json({error:"Invalid receipt request."})
            const member=await get("SELECT 1 FROM conversation_members WHERE conversation_id=? AND user_id=?",[conversationId,req.user.user_id])
            if(!member)return res.status(404).json({error:"Conversation not found."})
            const placeholders=messageIds.map(()=>"?").join(",")
            const messages=await all(`SELECT id,sender_id FROM chat_messages WHERE conversation_id=? AND sender_id<>? AND id IN (${placeholders})`,[conversationId,req.user.user_id,...messageIds])
            if(!messages.length)return res.json({success:true,updated:0})
            const stamp=now()
            if(status==="read")await run(`UPDATE chat_messages SET delivered_at=COALESCE(delivered_at,?),read_at=COALESCE(read_at,?) WHERE conversation_id=? AND sender_id<>? AND id IN (${placeholders})`,[stamp,stamp,conversationId,req.user.user_id,...messageIds])
            else await run(`UPDATE chat_messages SET delivered_at=COALESCE(delivered_at,?) WHERE conversation_id=? AND sender_id<>? AND id IN (${placeholders})`,[stamp,conversationId,req.user.user_id,...messageIds])
            const senderIds=[...new Set(messages.map(message=>message.sender_id))]
            const receipt={conversationId,messageIds:messages.map(message=>message.id),status,at:stamp}
            for(const senderId of senderIds)io.to("user:"+senderId).emit("message:receipt",receipt)
            res.json({success:true,updated:messages.length})
        }catch(error){next(error)}
    })

    return router
}

function attachMessagingSockets(io){
    io.use(async(socket,next)=>{
        try{
            const cookies=socket.handshake.headers.cookie||""
            const match=cookies.match(/(?:^|;\s*)uchat_session=([^;]+)/)
            if(!match)return next(new Error("Authentication required."))
            const token=decodeURIComponent(match[1])
            const tokenHash=crypto.createHash("sha256").update(token).digest("hex")
            const session=await get("SELECT s.user_id FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=? AND s.expires_at>? AND u.active=1",[tokenHash,now()])
            if(!session)return next(new Error("Authentication required."))
            socket.userId=session.user_id
            next()
        }catch(error){next(error)}
    })
    io.on("connection",socket=>{
        socket.join("user:"+socket.userId)
        socket.on("conversation:join",async(conversationId,ack)=>{
            try{
                if(!validId(conversationId))return typeof ack==="function"&&ack({error:"Invalid conversation."})
                const member=await get("SELECT 1 FROM conversation_members WHERE conversation_id=? AND user_id=?",[conversationId,socket.userId])
                if(!member)return typeof ack==="function"&&ack({error:"Conversation not found."})
                socket.join("conversation:"+conversationId)
                if(typeof ack==="function")ack({success:true})
            }catch{return typeof ack==="function"&&ack({error:"Could not join conversation."})}
        })
        socket.on("conversation:leave",conversationId=>{if(validId(conversationId))socket.leave("conversation:"+conversationId)})
    })
}

module.exports={createMessagingRouter,attachMessagingSockets}
