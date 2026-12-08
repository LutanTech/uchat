const express=require("express")
const crypto=require("crypto")
const {rateLimit}=require("express-rate-limit")
const {run,get,all}=require("./database")

const router=express.Router()
const sendLimit=rateLimit({windowMs:60*1000,limit:60,standardHeaders:"draft-8",legacyHeaders:false,message:{error:"You're sending messages too quickly."}})
const searchLimit=rateLimit({windowMs:60*1000,limit:30,standardHeaders:"draft-8",legacyHeaders:false})
const conversationLimit=rateLimit({windowMs:60*1000,limit:15,standardHeaders:"draft-8",legacyHeaders:false})
const keyLimit=rateLimit({windowMs:60*1000,limit:10,standardHeaders:"draft-8",legacyHeaders:false})
const now=()=>Math.floor(Date.now()/1000)
const validId=value=>typeof value==="string"&&/^[0-9a-f-]{36}$/i.test(value)
const validCiphertext=value=>typeof value==="string"&&value.length>=4&&value.length<=24000&&/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(value)
const validNonce=value=>typeof value==="string"&&/^[A-Za-z0-9+/]{16}$/.test(value)&&Buffer.from(value,"base64").length===12

function createMessagingRouter({requireAuth,io,sameOrigin}){
    router.use((req,res,next)=>["POST","PUT","DELETE"].includes(req.method)?sameOrigin(req,res,next):next())
    router.put("/keys/me",requireAuth,keyLimit,async(req,res,next)=>{
        try{
            const key=req.body.publicKey
            if(!key||key.kty!=="RSA"||key.alg!=="RSA-OAEP-256"||(key.use&&key.use!=="enc")||key.key_ops?.some(op=>op!=="encrypt")||typeof key.n!=="string"||!/^[A-Za-z0-9_-]+$/.test(key.n)||typeof key.e!=="string"||key.n.length<500||key.n.length>1200||key.e!=="AQAB"||["d","p","q","dp","dq","qi","oth"].some(field=>field in key))return res.status(400).json({error:"Invalid public encryption key."})
            let parsed
            try{parsed=crypto.createPublicKey({key,format:"jwk"})}catch{return res.status(400).json({error:"Malformed public encryption key."})}
            if(!parsed.asymmetricKeyDetails?.modulusLength||parsed.asymmetricKeyDetails.modulusLength<3072)return res.status(400).json({error:"Encryption keys must be at least 3072 bits."})
            const saved=await run("INSERT OR IGNORE INTO user_keys(user_id,public_jwk,updated_at) VALUES(?,?,?)",[req.user.user_id,JSON.stringify(key),now()])
            if(!saved.changes)return res.status(409).json({error:"This account already has a device key. Use the original browser or restore its key before adding another device."})
            res.json({success:true})
        }catch(error){next(error)}
    })
    router.get("/keys/:publicName",requireAuth,keyLimit,async(req,res,next)=>{
        try{
            const user=await get("SELECT u.id,k.public_jwk FROM users u JOIN user_keys k ON k.user_id=u.id WHERE u.public_name=? AND u.active=1",[req.params.publicName])
            if(!user)return res.status(404).json({error:"User encryption key not found."})
            res.json({publicKey:JSON.parse(user.public_jwk)})
        }catch(error){next(error)}
    })
    router.get("/conversations/:id/key-envelope",requireAuth,keyLimit,async(req,res,next)=>{
        try{
            const member=await get("SELECT 1 FROM conversation_members WHERE conversation_id=? AND user_id=?",[req.params.id,req.user.user_id])
            if(!member)return res.status(404).json({error:"Conversation not found."})
            const row=await get("SELECT envelope FROM conversation_keys WHERE conversation_id=? AND user_id=?",[req.params.id,req.user.user_id])
            const count=await get("SELECT COUNT(*) AS count FROM conversation_keys WHERE conversation_id=?",[req.params.id])
            res.json({envelope:row?.envelope||null,initialized:count.count===2})
        }catch(error){next(error)}
    })
    router.put("/conversations/:id/key-envelopes",requireAuth,keyLimit,async(req,res,next)=>{
        try{
            const conversationId=req.params.id,envelopes=req.body.envelopes
            if(!validId(conversationId)||!Array.isArray(envelopes)||envelopes.length!==2||!envelopes.every(item=>item&&typeof item.publicName==="string"&&typeof item.envelope==="string"&&item.envelope.length===512&&/^[A-Za-z0-9+/]{512}$/.test(item.envelope)&&Buffer.from(item.envelope,"base64").length===384))return res.status(400).json({error:"Invalid encrypted key envelopes."})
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
    router.get("/users/search",requireAuth,searchLimit,async(req,res,next)=>{
        try{
            const query=String(req.query.q||"").trim()
            if(!/^[A-Za-z0-9_]{3,24}$/.test(query))return res.json({users:[]})
            const users=await all("SELECT u.public_name,u.protocol_id FROM users u WHERE u.active=1 AND u.id<>? AND u.public_name=? COLLATE NOCASE AND NOT EXISTS(SELECT 1 FROM user_blocks b WHERE (b.blocker_user_id=? AND b.blocked_user_id=u.id) OR (b.blocker_user_id=u.id AND b.blocked_user_id=?)) LIMIT 1",[req.user.user_id,query,req.user.user_id,req.user.user_id])
            res.json({users:users.map(user=>({publicName:user.public_name,protocolId:user.protocol_id}))})
        }catch(error){next(error)}
    })

    router.get("/blocks",requireAuth,async(req,res,next)=>{
        try{
            const users=await all("SELECT u.public_name,b.created_at FROM user_blocks b JOIN users u ON u.id=b.blocked_user_id WHERE b.blocker_user_id=? ORDER BY b.created_at DESC",[req.user.user_id])
            res.json({users})
        }catch(error){next(error)}
    })
    router.post("/users/:publicName/block",requireAuth,conversationLimit,async(req,res,next)=>{
        try{
            const target=await get("SELECT id,public_name FROM users WHERE public_name=? COLLATE NOCASE AND active=1",[req.params.publicName])
            if(!target||target.id===req.user.user_id)return res.status(404).json({error:"User not found."})
            await run("INSERT OR IGNORE INTO user_blocks(blocker_user_id,blocked_user_id,created_at) VALUES(?,?,?)",[req.user.user_id,target.id,now()])
            await run("INSERT OR IGNORE INTO hidden_conversations(user_id,conversation_id,hidden_at) SELECT ?,mine.conversation_id,? FROM conversation_members mine JOIN conversation_members other ON other.conversation_id=mine.conversation_id WHERE mine.user_id=? AND other.user_id=?",[req.user.user_id,now(),req.user.user_id,target.id])
            await run("DELETE FROM e2ee_envelopes WHERE (sender_user_id=? AND target_user_id=?) OR (sender_user_id=? AND target_user_id=?)",[req.user.user_id,target.id,target.id,req.user.user_id])
            io.to("user:"+target.id).emit("user:blocked",{by:req.user.user_id})
            res.json({success:true})
        }catch(error){next(error)}
    })
    router.delete("/users/:publicName/block",requireAuth,async(req,res,next)=>{
        try{
            const target=await get("SELECT id FROM users WHERE public_name=? COLLATE NOCASE",[req.params.publicName])
            if(!target)return res.status(404).json({error:"User not found."})
            await run("DELETE FROM user_blocks WHERE blocker_user_id=? AND blocked_user_id=?",[req.user.user_id,target.id])
            res.json({success:true})
        }catch(error){next(error)}
    })
    router.delete("/conversations/:id",requireAuth,async(req,res,next)=>{
        try{
            if(!validId(req.params.id))return res.status(400).json({error:"Invalid conversation."})
            const member=await get("SELECT 1 FROM conversation_members WHERE conversation_id=? AND user_id=?",[req.params.id,req.user.user_id])
            if(!member)return res.status(404).json({error:"Conversation not found."})
            const clearedAt=now()
            await run("INSERT INTO hidden_conversations(user_id,conversation_id,hidden_at) VALUES(?,?,?) ON CONFLICT(user_id,conversation_id) DO UPDATE SET hidden_at=excluded.hidden_at",[req.user.user_id,req.params.id,clearedAt])
            await run("INSERT INTO conversation_clears(user_id,conversation_id,cleared_at) VALUES(?,?,?) ON CONFLICT(user_id,conversation_id) DO UPDATE SET cleared_at=excluded.cleared_at",[req.user.user_id,req.params.id,clearedAt])
            await run("DELETE FROM conversation_unread WHERE user_id=? AND conversation_id=?",[req.user.user_id,req.params.id])
            res.json({success:true,clearedAt})
        }catch(error){next(error)}
    })
    router.post("/conversations",requireAuth,conversationLimit,async(req,res,next)=>{
        try{
            const publicName=String(req.body.publicName||"").trim()
            if(!/^[A-Za-z0-9_]{3,24}$/.test(publicName))return res.status(400).json({error:"Enter a valid public username."})
            const recipient=await get("SELECT id,public_name,protocol_id FROM users WHERE public_name=? COLLATE NOCASE AND active=1",[publicName])
            if(!recipient)return res.status(404).json({error:"User not found."})
            const blocked=await get("SELECT 1 FROM user_blocks WHERE (blocker_user_id=? AND blocked_user_id=?) OR (blocker_user_id=? AND blocked_user_id=?)",[req.user.user_id,recipient.id,recipient.id,req.user.user_id])
            if(blocked)return res.status(403).json({error:"This conversation is unavailable."})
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
            await run("DELETE FROM hidden_conversations WHERE user_id=? AND conversation_id=?",[req.user.user_id,conversation.id])
            res.status(200).json({conversation:{id:conversation.id,recipient:{publicName:recipient.public_name,protocolId:recipient.protocol_id}}})
        }catch(error){next(error)}
    })

    router.get("/conversations",requireAuth,async(req,res,next)=>{
        try{
            const conversations=await all(`SELECT c.id,c.created_at,
                u.public_name AS recipient_public_name,u.protocol_id AS recipient_protocol_id,
                (SELECT cc.cleared_at FROM conversation_clears cc WHERE cc.user_id=mine.user_id AND cc.conversation_id=c.id) AS cleared_at,
                (SELECT m.ciphertext FROM chat_messages m WHERE m.conversation_id=c.id ORDER BY m.created_at DESC,m.id DESC LIMIT 1) AS last_ciphertext,
                (SELECT m.protocol_version FROM chat_messages m WHERE m.conversation_id=c.id ORDER BY m.created_at DESC,m.id DESC LIMIT 1) AS last_protocol_version,
                (SELECT m.created_at FROM chat_messages m WHERE m.conversation_id=c.id AND m.created_at>COALESCE((SELECT cc.cleared_at FROM conversation_clears cc WHERE cc.user_id=mine.user_id AND cc.conversation_id=c.id),0) ORDER BY m.created_at DESC,m.id DESC LIMIT 1) AS last_message_at
                FROM conversations c
                JOIN conversation_members mine ON mine.conversation_id=c.id AND mine.user_id=?
                LEFT JOIN hidden_conversations hidden ON hidden.conversation_id=c.id AND hidden.user_id=mine.user_id
                JOIN conversation_members other ON other.conversation_id=c.id AND other.user_id<>mine.user_id
                JOIN users u ON u.id=other.user_id
                WHERE hidden.conversation_id IS NULL
                ORDER BY COALESCE(last_message_at,c.created_at) DESC,c.id DESC LIMIT 100`,[req.user.user_id])
            res.json({conversations:await Promise.all(conversations.map(async({last_ciphertext,...conversation})=>({...conversation,last_message_at:conversation.last_message_at||null,unread_count:(await get("SELECT COUNT(*) AS count FROM conversation_unread WHERE conversation_id=? AND user_id=?",[conversation.id,req.user.user_id])).count})))})
        }catch(error){next(error)}
    })

    router.post("/conversations/:id/read",requireAuth,async(req,res,next)=>{
        try{
            const id=req.params.id
            if(!validId(id))return res.status(400).json({error:"Invalid conversation."})
            const member=await get("SELECT 1 FROM conversation_members WHERE conversation_id=? AND user_id=?",[id,req.user.user_id])
            if(!member)return res.status(404).json({error:"Conversation not found."})
            await run("DELETE FROM conversation_unread WHERE conversation_id=? AND user_id=?",[id,req.user.user_id])
            res.json({success:true})
        }catch(error){next(error)}
    })
    router.get("/conversations/:id/messages",requireAuth,async(req,res,next)=>{
        try{
            const id=req.params.id
            if(!validId(id))return res.status(400).json({error:"Invalid conversation."})
            const member=await get("SELECT 1 FROM conversation_members WHERE conversation_id=? AND user_id=?",[id,req.user.user_id])
            if(!member)return res.status(404).json({error:"Conversation not found."})
            const before=Number(req.query.before)||now()+1,beforeId=typeof req.query.beforeId==="string"?req.query.beforeId:null,limit=Math.min(100,Math.max(1,Number(req.query.limit)||30))
            const rows=await all(`SELECT m.id,m.ciphertext,m.nonce,m.protocol_version,m.created_at,u.public_name AS sender_public_name,m.sender_id
                FROM chat_messages m JOIN users u ON u.id=m.sender_id
                WHERE m.conversation_id=? AND m.created_at>COALESCE((SELECT cleared_at FROM conversation_clears WHERE user_id=? AND conversation_id=?),0) AND (m.created_at<? OR (m.created_at=? AND (? IS NULL OR m.id<?)))
                ORDER BY m.created_at DESC,m.id DESC LIMIT ?`,[id,req.user.user_id,id,before,before,beforeId,beforeId,limit+1])
            const hasMore=rows.length>limit,page=rows.slice(0,limit).reverse()
            res.json({messages:page.map(message=>({...message,is_mine:message.sender_id===req.user.user_id,sender_id:undefined})),hasMore})
        }catch(error){next(error)}
    })

router.post("/conversations/:id/messages",requireAuth,sendLimit,async(req,res,next)=>{
        try{
            const conversationId=req.params.id
            if(!validId(conversationId))return res.status(400).json({error:"Invalid conversation."})
            const {ciphertext,nonce,protocolVersion}=req.body
            if(!validCiphertext(ciphertext)||Buffer.from(ciphertext,"base64").length>16384||!validNonce(nonce)||protocolVersion!=="uchat-aesgcm-v1")return res.status(400).json({error:"Invalid encrypted message payload."})
            const members=await all("SELECT user_id FROM conversation_members WHERE conversation_id=?",[conversationId])
            if(!members.some(member=>member.user_id===req.user.user_id))return res.status(404).json({error:"Conversation not found."})
            if(members.length!==2)return res.status(409).json({error:"This messaging pipeline currently supports direct conversations only."})
            const blocked=await get("SELECT 1 FROM user_blocks WHERE (blocker_user_id=? AND blocked_user_id=?) OR (blocker_user_id=? AND blocked_user_id=?)",[req.user.user_id,members.find(member=>member.user_id!==req.user.user_id)?.user_id, members.find(member=>member.user_id!==req.user.user_id)?.user_id,req.user.user_id])
            if(blocked)return res.status(403).json({error:"This conversation is unavailable."})
            const message={id:crypto.randomUUID(),conversation_id:conversationId,sender_id:req.user.user_id,ciphertext,nonce,protocol_version:protocolVersion,created_at:now()}
            await run("INSERT INTO chat_messages(id,conversation_id,sender_id,ciphertext,nonce,protocol_version,created_at) VALUES(?,?,?,?,?,?,?)",[message.id,conversationId,req.user.user_id,ciphertext,nonce,protocolVersion,message.created_at])
            const recipientId=members.find(member=>member.user_id!==req.user.user_id)?.user_id
            if(recipientId){await run("DELETE FROM hidden_conversations WHERE conversation_id=?",[conversationId]);await run("INSERT OR IGNORE INTO conversation_unread(user_id,conversation_id,message_id) VALUES(?,?,?)",[recipientId,conversationId,message.id])}
            const sender=await get("SELECT public_name FROM users WHERE id=?",[req.user.user_id])
            const payload={id:message.id,conversation_id:conversationId,ciphertext,nonce,protocol_version:protocolVersion,created_at:message.created_at,sender_public_name:sender.public_name}
            for(const member of members)io.to("user:"+member.user_id).emit("message:new",{...payload,is_mine:member.user_id===req.user.user_id})
            res.status(201).json({message:{...payload,is_mine:true}})
        }catch(error){next(error)}
    })

    return router
}

function attachMessagingSockets(io){
    const attempts=new Map()
    io.use(async(socket,next)=>{
        const address=socket.handshake.address||"unknown"
        const current=Date.now(),entry=attempts.get(address)
        if(entry&&entry.until>current&&entry.count>=30)return next(new Error("Connection rate limit exceeded."))
        if(!entry||entry.until<=current)attempts.set(address,{count:1,until:current+60000})
        else entry.count++
        if(attempts.size>10000)attempts.clear()
        const origin=socket.handshake.headers.origin
        const requestHost=socket.handshake.headers.host
        try{
            const expected=process.env.APP_ORIGIN?new URL(process.env.APP_ORIGIN).origin:null
            const localHosts=["localhost","127.0.0.1","::1"]
            const requestHostname=requestHost?new URL("http://"+requestHost).hostname.replace("[","").replace("]","").toLowerCase():""
            const localDevelopmentRequest=process.env.NODE_ENV!=="production"&&localHosts.includes(requestHostname)
            if(!origin){
                const fetchSite=socket.handshake.headers["sec-fetch-site"]
                const referer=socket.handshake.headers.referer
                if(localDevelopmentRequest){}else{
                    if(fetchSite&&fetchSite!=="same-origin")throw new Error("Invalid fetch site")
                    if(!expected||!requestHost||requestHost.toLowerCase()!==new URL(expected).host.toLowerCase())throw new Error("Invalid request host")
                    if(referer&&new URL(referer).origin!==expected)throw new Error("Invalid referer")
                    if(!referer&&fetchSite!=="same-origin")throw new Error("Missing origin")
                }
            }else{
                const parsed=new URL(origin)
                const sameHost=!!requestHost&&parsed.host.toLowerCase()===requestHost.toLowerCase()
                const localDevelopmentOrigin=process.env.NODE_ENV!=="production"&&localHosts.includes(parsed.hostname.toLowerCase())
                if(!localDevelopmentOrigin&&(expected?parsed.origin!==expected:!sameHost))throw new Error("Invalid origin")
            }
        }catch(error){console.error("[UChat][Socket] Origin rejected",{origin,host:requestHost,appOrigin:process.env.APP_ORIGIN||null,environment:process.env.NODE_ENV||"development",reason:error.message});return next(new Error("Origin not allowed."))}
        try{
            const cookies=socket.handshake.headers.cookie||""
            const match=cookies.match(/(?:^|;\s*)uchat_session=([^;]+)/)
            if(!match)return next(new Error("Authentication required."))
            const token=decodeURIComponent(match[1])
            const tokenHash=crypto.createHash("sha256").update(token).digest("hex")
            const session=await get("SELECT s.user_id FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=? AND s.expires_at>? AND u.active=1",[tokenHash,now()])
            if(!session)return next(new Error("Authentication required."))
            socket.userId=session.user_id
            socket.sessionTokenHash=tokenHash
            next()
        }catch(error){next(error)}
    })
    io.on("connection",socket=>{
        socket.use(async(packet,next)=>{
            try{
                const session=await get("SELECT 1 FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=? AND s.expires_at>? AND u.active=1 AND s.user_id=?",[socket.sessionTokenHash,now(),socket.userId])
                if(!session){socket.disconnect(true);return next(new Error("Session expired."))}
                next()
            }catch(error){next(error)}
        })
        socket.join("user:"+socket.userId)
        socket.on("identity:compare",async(data,ack)=>{
            try{
                if(!data||!validId(data.conversationId)||!validId(data.targetProtocolId)||typeof data.numeric!=="string"||data.numeric.length<10||data.numeric.length>128||!validId(data.requestId))return typeof ack==="function"&&ack({error:"Invalid identity comparison request."})
                const members=await all("SELECT u.id,u.protocol_id FROM conversation_members cm JOIN users u ON u.id=cm.user_id WHERE cm.conversation_id=?",[data.conversationId])
                const sender=members.find(member=>member.id===socket.userId),target=members.find(member=>member.protocol_id===data.targetProtocolId)
                if(!sender||!target||sender.id===target.id)return typeof ack==="function"&&ack({error:"Conversation participant mismatch."})
                io.to("user:"+target.id).emit("identity:compare:request",{conversationId:data.conversationId,senderProtocolId:sender.protocol_id,numeric:data.numeric,requestId:data.requestId})
                if(typeof ack==="function")ack({success:true})
            }catch{return typeof ack==="function"&&ack({error:"Identity comparison could not be delivered."})}
        })
        socket.on("identity:compare:result",async(data,ack)=>{
            try{
                if(!data||!validId(data.conversationId)||!validId(data.targetProtocolId)||!validId(data.requestId)||typeof data.matched!=="boolean")return typeof ack==="function"&&ack({error:"Invalid identity comparison result."})
                const members=await all("SELECT u.id,u.protocol_id FROM conversation_members cm JOIN users u ON u.id=cm.user_id WHERE cm.conversation_id=?",[data.conversationId])
                const sender=members.find(member=>member.id===socket.userId),target=members.find(member=>member.protocol_id===data.targetProtocolId)
                if(!sender||!target||sender.id===target.id)return typeof ack==="function"&&ack({error:"Conversation participant mismatch."})
                io.to("user:"+target.id).emit("identity:compare:result",{conversationId:data.conversationId,requestId:data.requestId,matched:data.matched})
                if(typeof ack==="function")ack({success:true})
            }catch{return typeof ack==="function"&&ack({error:"Identity comparison result could not be delivered."})}
        })
        socket.on("typing:start",async conversationId=>{if(typeof conversationId!=="string"||!validId(conversationId))return;const room="conversation:"+conversationId;if(!socket.rooms.has(room))return;const other=await get("SELECT user_id FROM conversation_members WHERE conversation_id=? AND user_id<>? LIMIT 1",[conversationId,socket.userId]);if(!other)return;const blocked=await get("SELECT 1 FROM user_blocks WHERE (blocker_user_id=? AND blocked_user_id=?) OR (blocker_user_id=? AND blocked_user_id=?)",[socket.userId,other.user_id,other.user_id,socket.userId]);if(!blocked)socket.to(room).emit("typing",{conversationId,typing:true})})
        socket.on("typing:stop",async conversationId=>{if(typeof conversationId!=="string"||!validId(conversationId))return;const room="conversation:"+conversationId;if(!socket.rooms.has(room))return;const other=await get("SELECT user_id FROM conversation_members WHERE conversation_id=? AND user_id<>? LIMIT 1",[conversationId,socket.userId]);if(!other)return;const blocked=await get("SELECT 1 FROM user_blocks WHERE (blocker_user_id=? AND blocked_user_id=?) OR (blocker_user_id=? AND blocked_user_id=?)",[socket.userId,other.user_id,other.user_id,socket.userId]);if(!blocked)socket.to(room).emit("typing",{conversationId,typing:false})})
        socket.on("terminal:hello",async data=>{try{if(!data||!validId(data.conversationId)||!data.publicKey||data.publicKey.kty!=="EC"||data.publicKey.crv!=="P-256"||typeof data.publicKey.x!=="string"||data.publicKey.x.length>64||typeof data.publicKey.y!=="string"||data.publicKey.y.length>64)return;const room="conversation:"+data.conversationId;if(!socket.rooms.has(room))return;const other=await get("SELECT u.id FROM conversation_members cm JOIN users u ON u.id=cm.user_id WHERE cm.conversation_id=? AND cm.user_id<>? AND u.active=1 LIMIT 1",[data.conversationId,socket.userId]);if(!other)return;const blocked=await get("SELECT 1 FROM user_blocks WHERE (blocker_user_id=? AND blocked_user_id=?) OR (blocker_user_id=? AND blocked_user_id=?)",[socket.userId,other.id,other.id,socket.userId]);if(blocked)return;const sender=await get("SELECT public_name FROM users WHERE id=? AND active=1",[socket.userId]);socket.to(room).emit("terminal:hello",{conversationId:data.conversationId,senderId:socket.userId,publicName:sender?.public_name,publicKey:data.publicKey,reply:data.reply===true})}catch{}})
        socket.on("terminal:input",async data=>{try{if(!data||!validId(data.conversationId)||!Number.isSafeInteger(data.revision)||data.revision<1||typeof data.iv!=="string"||data.iv.length>64||typeof data.ciphertext!=="string"||data.ciphertext.length>12000||typeof data.lineId!=="string"||data.lineId.length>64)return;const stamp=Date.now();socket.data.terminalTimes=(socket.data.terminalTimes||[]).filter(value=>stamp-value<1000);if(socket.data.terminalTimes.length>=30)return;socket.data.terminalTimes.push(stamp);const room="conversation:"+data.conversationId;if(!socket.rooms.has(room))return;const other=await get("SELECT u.id FROM conversation_members cm JOIN users u ON u.id=cm.user_id WHERE cm.conversation_id=? AND cm.user_id<>? AND u.active=1 LIMIT 1",[data.conversationId,socket.userId]);if(!other)return;const blocked=await get("SELECT 1 FROM user_blocks WHERE (blocker_user_id=? AND blocked_user_id=?) OR (blocker_user_id=? AND blocked_user_id=?)",[socket.userId,other.id,other.id,socket.userId]);if(blocked)return;const sender=await get("SELECT public_name FROM users WHERE id=? AND active=1",[socket.userId]);if(!sender)return;socket.to(room).emit("terminal:line",{conversationId:data.conversationId,senderId:socket.userId,lineId:data.lineId,publicName:sender.public_name,revision:data.revision,iv:data.iv,ciphertext:data.ciphertext,active:true})}catch{}})
        socket.on("terminal:commit",async data=>{try{if(!data||!validId(data.conversationId)||typeof data.lineId!=="string"||data.lineId.length>64)return;const room="conversation:"+data.conversationId;if(!socket.rooms.has(room))return;const other=await get("SELECT u.id FROM conversation_members cm JOIN users u ON u.id=cm.user_id WHERE cm.conversation_id=? AND cm.user_id<>? AND u.active=1 LIMIT 1",[data.conversationId,socket.userId]);if(!other)return;const blocked=await get("SELECT 1 FROM user_blocks WHERE (blocker_user_id=? AND blocked_user_id=?) OR (blocker_user_id=? AND blocked_user_id=?)",[socket.userId,other.id,other.id,socket.userId]);if(!blocked)socket.to(room).emit("terminal:commit",{conversationId:data.conversationId,senderId:socket.userId,lineId:data.lineId})}catch{}})
        socket.on("terminal:clear",async data=>{try{if(!data||!validId(data.conversationId))return;const room="conversation:"+data.conversationId;if(!socket.rooms.has(room))return;const other=await get("SELECT u.id FROM conversation_members cm JOIN users u ON u.id=cm.user_id WHERE cm.conversation_id=? AND cm.user_id<>? AND u.active=1 LIMIT 1",[data.conversationId,socket.userId]);if(!other)return;const blocked=await get("SELECT 1 FROM user_blocks WHERE (blocker_user_id=? AND blocked_user_id=?) OR (blocker_user_id=? AND blocked_user_id=?)",[socket.userId,other.id,other.id,socket.userId]);if(!blocked)socket.to(room).emit("terminal:clear",{conversationId:data.conversationId})}catch{}})
        socket.on("terminal:presence",async data=>{try{if(!data||!validId(data.conversationId)||typeof data.active!=="boolean")return;const room="conversation:"+data.conversationId;if(!socket.rooms.has(room))return;const other=await get("SELECT u.id FROM conversation_members cm JOIN users u ON u.id=cm.user_id WHERE cm.conversation_id=? AND cm.user_id<>? AND u.active=1 LIMIT 1",[data.conversationId,socket.userId]);if(!other)return;const blocked=await get("SELECT 1 FROM user_blocks WHERE (blocker_user_id=? AND blocked_user_id=?) OR (blocker_user_id=? AND blocked_user_id=?)",[socket.userId,other.id,other.id,socket.userId]);if(blocked)return;const sender=await get("SELECT public_name FROM users WHERE id=? AND active=1",[socket.userId]);if(!sender)return;socket.data.liveConversations=socket.data.liveConversations||{};if(data.active)socket.data.liveConversations[data.conversationId]=true;else delete socket.data.liveConversations[data.conversationId];io.to("user:"+other.id).emit("terminal:presence",{conversationId:data.conversationId,senderId:socket.userId,publicName:sender.public_name,active:data.active})}catch{}});socket.on("terminal:stop",async data=>{try{if(!data||!validId(data.conversationId))return;const room="conversation:"+data.conversationId;if(!socket.rooms.has(room))return;const other=await get("SELECT u.id FROM conversation_members cm JOIN users u ON u.id=cm.user_id WHERE cm.conversation_id=? AND cm.user_id<>? AND u.active=1 LIMIT 1",[data.conversationId,socket.userId]);if(!other)return;const blocked=await get("SELECT 1 FROM user_blocks WHERE (blocker_user_id=? AND blocked_user_id=?) OR (blocker_user_id=? AND blocked_user_id=?)",[socket.userId,other.id,other.id,socket.userId]);if(!blocked){const sender=await get("SELECT public_name FROM users WHERE id=? AND active=1",[socket.userId]);socket.to(room).emit("terminal:line",{conversationId:data.conversationId,senderId:socket.userId,lineId:data.lineId,publicName:sender?.public_name,active:false})}}catch{}})
        socket.on("conversation:join",async(conversationId,ack)=>{
            try{
                if(!validId(conversationId))return typeof ack==="function"&&ack({error:"Invalid conversation."})
                const member=await get("SELECT 1 FROM conversation_members WHERE conversation_id=? AND user_id=?",[conversationId,socket.userId])
                if(!member)return typeof ack==="function"&&ack({error:"Conversation not found."})
                socket.join("conversation:"+conversationId)
                if(typeof ack==="function")ack({success:true})
            }catch{return typeof ack==="function"&&ack({error:"Could not join conversation."})}
        })
        socket.on("conversation:leave",conversationId=>{if(validId(conversationId))socket.leave("conversation:"+conversationId)});socket.on("disconnect",async()=>{const live=socket.data.liveConversations||{};for(const conversationId of Object.keys(live)){try{const other=await get("SELECT u.id FROM conversation_members cm JOIN users u ON u.id=cm.user_id WHERE cm.conversation_id=? AND cm.user_id<>? AND u.active=1 LIMIT 1",[conversationId,socket.userId]);const sender=await get("SELECT public_name FROM users WHERE id=? AND active=1",[socket.userId]);if(other&&sender)io.to("user:"+other.id).emit("terminal:presence",{conversationId,senderId:socket.userId,publicName:sender.public_name,active:false})}catch{}}})
    })
}

module.exports={createMessagingRouter,attachMessagingSockets}
