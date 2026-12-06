require("dotenv").config()
const express=require("express")
const http=require("http")
const path=require("path")
const crypto=require("crypto")
const {Server}=require("socket.io")
const {rateLimit}=require("express-rate-limit")
const helmet=require("helmet")
const argon2=require("argon2")
const {run,get,all,initializeDatabase}=require("./lib/database")
const {createMessagingRouter,attachMessagingSockets}=require("./lib/messaging")
const {createE2EERelayRouter}=require("./lib/e2ee-relay")

const app=express()
const server=http.createServer(app)
const io=new Server(server,{maxHttpBufferSize:40*1024*1024,perMessageDeflate:false})
const PORT=Number(process.env.PORT)||3000
const COOKIE_NAME="uchat_session"
const ADMIN_COOKIE_NAME="uchat_admin_session"
const adminSessions=new Map()
const SESSION_DAYS=30
const isProduction=process.env.NODE_ENV==="production"
const adminLimit=rateLimit({windowMs:15*60*1000,limit:5,standardHeaders:"draft-8",legacyHeaders:false})
const postLimit=rateLimit({windowMs:60*1000,limit:8,standardHeaders:"draft-8",legacyHeaders:false})
const authLimit=rateLimit({windowMs:15*60*1000,limit:10,standardHeaders:"draft-8",legacyHeaders:false,message:{error:"Too many attempts. Try again later."}})
app.disable("x-powered-by")
app.set("trust proxy",process.env.TRUST_PROXY==="1"?1:false)
app.use(helmet({contentSecurityPolicy:{directives:{"default-src":["'self'"],"script-src":["'self'"],"style-src":["'self'","https://cdnjs.cloudflare.com"],"font-src":["'self'","https://cdnjs.cloudflare.com"],"img-src":["'self'","data:","blob:"],"media-src":["'self'","blob:"],"connect-src":["'self'"],"object-src":["'none'"],"base-uri":["'self'"],"frame-ancestors":["'none'"]}}}))
app.use("/api/e2ee/envelopes",express.json({limit:"40mb"}))
app.use(express.json({limit:"1mb"}))
app.use(express.urlencoded({extended:false,limit:"16kb"}))
app.use(express.static(path.join(__dirname,"public"),{index:false,fallthrough:true}))

function hashToken(token){return crypto.createHash("sha256").update(token).digest("hex")}
function validUsername(value){return typeof value==="string"&&/^[A-Za-z0-9_]{3,24}$/.test(value)}
function validPassword(value){return typeof value==="string"&&value.length>=10&&value.length<=128}
function sameOrigin(req,res,next){
    const origin=req.get("origin")
    if(!origin)return res.status(403).json({error:"An approved request origin is required."})
    try{
        const expected=process.env.APP_ORIGIN?new URL(process.env.APP_ORIGIN).origin:req.protocol+"://"+req.get("host")
        if(new URL(origin).origin!==expected)return res.status(403).json({error:"Invalid request origin."})
    }catch{return res.status(403).json({error:"Invalid request origin."})}
    next()
}
function setSessionCookie(res,token){
    res.cookie(COOKIE_NAME,token,{httpOnly:true,secure:isProduction,sameSite:"strict",path:"/",maxAge:SESSION_DAYS*86400000})
}
async function requireAdmin(req,res,next){const token=req.cookies?.[ADMIN_COOKIE_NAME],key=token?hashToken(token):null,expires=key?adminSessions.get(key):null;if(!expires||expires<=Date.now()){if(key)adminSessions.delete(key);return res.status(401).json({error:"Admin sign in required."})}req.admin=true;next()}
async function requireAuth(req,res,next){
    try{
        const token=req.cookies?.[COOKIE_NAME]
        if(!token)return res.status(401).json({error:"Sign in required."})
        const session=await get("SELECT s.user_id,u.public_name,u.protocol_id FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=? AND s.expires_at>? AND u.active=1",[hashToken(token),Math.floor(Date.now()/1000)])
        if(!session)return res.status(401).json({error:"Session expired. Sign in again."})
        req.user=session
        next()
    }catch(error){next(error)}
}
app.use((req,res,next)=>{
    const cookie=req.headers.cookie
    req.cookies={}
    if(cookie){
        for(const name of [COOKIE_NAME,ADMIN_COOKIE_NAME]){
            const match=cookie.match(new RegExp("(?:^|;\\s*)"+name+"=([^;]+)"))
            if(match){try{req.cookies[name]=decodeURIComponent(match[1])}catch{}}
        }
    }
    next()
})
app.get("/",(req,res)=>res.sendFile(path.join(__dirname,"public","index.html")))
app.get("/chat",(req,res)=>res.sendFile(path.join(__dirname,"public","chat.html")) )
app.get("/admin",(req,res)=>res.sendFile(path.join(__dirname,"public","admin.html")) )
app.use("/api",(req,res,next)=>{res.set("Cache-Control","no-store, private");res.set("Pragma","no-cache");next()})
app.use("/api",createMessagingRouter({requireAuth,io,sameOrigin}))
app.use("/api",createE2EERelayRouter({requireAuth,io,sameOrigin}))
app.get("/api/health",(req,res)=>res.json({status:"ok",service:"UChat"}))
app.post("/api/register",authLimit,sameOrigin,async(req,res,next)=>{
    try{
        const username=String(req.body.username||"").trim()
        const publicName=String(req.body.publicName||"").trim().replace(/^@/,"").toLowerCase()
        const password=req.body.password
        if(!validUsername(username))return res.status(400).json({error:"Your login username must be 3 to 24 characters and use letters, numbers or underscores."})
        if(!validUsername(publicName))return res.status(400).json({error:"Your public username must be 3 to 24 characters and use letters, numbers or underscores."})
        if(!validPassword(password))return res.status(400).json({error:"Password must contain between 10 and 128 characters."})
        if(await get("SELECT id FROM users WHERE username=? COLLATE NOCASE",[username]))return res.status(409).json({error:"That login username is already taken."})
        if(await get("SELECT id FROM users WHERE public_name=? COLLATE NOCASE",[publicName]))return res.status(409).json({error:"That public username is already taken."})
        const passwordHash=await argon2.hash(password,{type:argon2.argon2id,memoryCost:19456,timeCost:2,parallelism:1})
        const created=await run("INSERT INTO users(username,password,public_name,protocol_id) VALUES(?,?,?,?)",[username,passwordHash,publicName,crypto.randomUUID()])
        await issueSession(created.id,res)
        res.status(201).json({success:true,user:{publicName,protocolId:await get("SELECT protocol_id FROM users WHERE id=?",[created.id]).then(row=>row.protocol_id)}})
    }catch(error){next(error)}
})

async function issueSession(userId,res){
    const token=crypto.randomBytes(32).toString("base64url")
    const expires=Math.floor(Date.now()/1000)+SESSION_DAYS*86400
    await run("INSERT INTO sessions(user_id,token_hash,expires_at) VALUES(?,?,?)",[userId,hashToken(token),expires])
    setSessionCookie(res,token)
}

app.post("/api/login",authLimit,sameOrigin,async(req,res,next)=>{
    try{
        const username=String(req.body.username||"").trim()
        const password=String(req.body.password||"")
        const user=await get("SELECT id,username,password,public_name,protocol_id FROM users WHERE username=? COLLATE NOCASE AND active=1",[username])
        if(!user)return res.status(401).json({error:"Invalid username or password."})
        let valid=false
        if(user.password.startsWith("$argon2"))valid=await argon2.verify(user.password,password)
        if(!valid)return res.status(401).json({error:"Invalid username or password."})
        await run("DELETE FROM sessions WHERE user_id=? AND expires_at<=?",[user.id,Math.floor(Date.now()/1000)])
        await issueSession(user.id,res)
        res.json({success:true,user:{publicName:user.public_name,protocolId:user.protocol_id}})
    }catch(error){next(error)}
})

app.post("/api/logout",sameOrigin,async(req,res,next)=>{
    try{
        const token=req.cookies?.[COOKIE_NAME]
        const session=token?await get("SELECT user_id FROM sessions WHERE token_hash=?",[hashToken(token)]):null
        if(token)await run("DELETE FROM sessions WHERE token_hash=?",[hashToken(token)])
        if(session)io.in("user:"+session.user_id).disconnectSockets(true)
        res.clearCookie(COOKIE_NAME,{httpOnly:true,secure:isProduction,sameSite:"strict",path:"/"})
        res.json({success:true})
    }catch(error){next(error)}
})

app.get("/api/me",requireAuth,(req,res)=>res.json({user:{publicName:req.user.public_name,protocolId:req.user.protocol_id}}))
app.put("/api/profile/username",requireAuth,sameOrigin,async(req,res,next)=>{
    try{
        const publicName=String(req.body.publicName||"").trim().replace(/^@/,"").toLowerCase()
        if(!validUsername(publicName))return res.status(400).json({error:"Use 3 to 24 letters, numbers or underscores."})
        if(await get("SELECT id FROM users WHERE public_name=? COLLATE NOCASE AND id<>?",[publicName,req.user.user_id]))return res.status(409).json({error:"That public username is already taken."})
        await run("UPDATE users SET public_name=? WHERE id=?",[publicName,req.user.user_id])
        res.json({success:true,publicName})
    }catch(error){next(error)}
})

app.post("/api/admin/login",adminLimit,sameOrigin,async(req,res,next)=>{try{const configured=process.env.UCHAT_ADMIN_PASSWORD;if(typeof configured!=="string"||configured.length<24)return res.status(503).json({error:"Admin access is not configured. Set UCHAT_ADMIN_PASSWORD to a secret of at least 24 characters."});const supplied=typeof req.body.password==="string"?req.body.password:"",expected=crypto.createHash("sha256").update(configured).digest(),actual=crypto.createHash("sha256").update(supplied).digest();if(!crypto.timingSafeEqual(expected,actual))return res.status(401).json({error:"Invalid admin password."});const token=crypto.randomBytes(32).toString("base64url");adminSessions.set(hashToken(token),Date.now()+8*60*60*1000);res.cookie(ADMIN_COOKIE_NAME,token,{httpOnly:true,secure:isProduction,sameSite:"strict",path:"/",maxAge:8*60*60*1000});res.json({success:true})}catch(error){next(error)}})
app.post("/api/admin/logout",sameOrigin,(req,res)=>{const token=req.cookies?.[ADMIN_COOKIE_NAME];if(token)adminSessions.delete(hashToken(token));res.clearCookie(ADMIN_COOKIE_NAME,{httpOnly:true,secure:isProduction,sameSite:"strict",path:"/"});res.json({success:true})})
app.get("/api/admin/session",requireAdmin,(req,res)=>res.json({authenticated:true}))
app.get("/api/admin/users",requireAdmin,async(req,res,next)=>{try{const users=await all("SELECT u.id,u.username,u.public_name,u.active,COALESCE(b.reason,'') AS ban_reason,(SELECT COUNT(*) FROM e2ee_devices d WHERE d.user_id=u.id) AS device_count FROM users u LEFT JOIN admin_bans b ON b.user_id=u.id ORDER BY u.id DESC");res.json({users,total:users.length})}catch(error){next(error)}})
app.post("/api/admin/users/:id/ban",requireAdmin,sameOrigin,async(req,res,next)=>{try{const id=Number(req.params.id);if(!Number.isSafeInteger(id)||id<1)return res.status(400).json({error:"Invalid account."});const user=await get("SELECT id,public_name FROM users WHERE id=?",[id]);if(!user)return res.status(404).json({error:"Account not found."});const reason=String(req.body.reason||"").trim().slice(0,300);await run("UPDATE users SET active=0 WHERE id=?",[id]);await run("INSERT INTO admin_bans(user_id,reason,created_at) VALUES(?,?,?) ON CONFLICT(user_id) DO UPDATE SET reason=excluded.reason,created_at=excluded.created_at",[id,reason,Math.floor(Date.now()/1000)]);await run("DELETE FROM sessions WHERE user_id=?",[id]);await run("DELETE FROM e2ee_envelopes WHERE sender_user_id=? OR target_user_id=?",[id,id]);io.in("user:"+id).disconnectSockets(true);res.json({success:true,publicName:user.public_name,reason})}catch(error){next(error)}})
app.post("/api/admin/users/:id/unban",requireAdmin,sameOrigin,async(req,res,next)=>{try{const id=Number(req.params.id);if(!Number.isSafeInteger(id)||id<1)return res.status(400).json({error:"Invalid account."});const result=await run("UPDATE users SET active=1 WHERE id=?",[id]);if(!result.changes)return res.status(404).json({error:"Account not found."});await run("DELETE FROM admin_bans WHERE user_id=?",[id]);res.json({success:true})}catch(error){next(error)}})
app.delete("/api/admin/users/:id",requireAdmin,sameOrigin,async(req,res,next)=>{try{const id=Number(req.params.id);if(!Number.isSafeInteger(id)||id<1)return res.status(400).json({error:"Invalid account."});const user=await get("SELECT id,username,public_name FROM users WHERE id=?",[id]);if(!user)return res.status(404).json({error:"Account not found."});await run("DELETE FROM conversations WHERE id IN (SELECT conversation_id FROM conversation_members WHERE user_id=?)",[id]);await run("DELETE FROM users WHERE id=?",[id]);io.in("user:"+id).disconnectSockets(true);res.json({success:true,deleted:{username:user.username,publicName:user.public_name}})}catch(error){next(error)}})
app.get("/api/posts",requireAuth,async(req,res,next)=>{
    try{
        await run("DELETE FROM posts WHERE expires_at<=?",[Math.floor(Date.now()/1000)])
        const posts=await all("SELECT p.id,p.body,p.created_at,p.expires_at,u.public_name FROM posts p JOIN users u ON u.id=p.user_id WHERE p.expires_at>? AND u.active=1 ORDER BY p.created_at DESC LIMIT 100",[Math.floor(Date.now()/1000)])
        res.json({posts})
    }catch(error){next(error)}
})

app.post("/api/posts",requireAuth,postLimit,sameOrigin,async(req,res,next)=>{
    try{
        const body=typeof req.body.body==="string"?req.body.body.trim():""
        if(!body||body.length>1000)return res.status(400).json({error:"Posts must contain between 1 and 1000 characters."})
        const now=Math.floor(Date.now()/1000)
        const result=await run("INSERT INTO posts(user_id,body,created_at,expires_at) VALUES(?,?,?,?)",[req.user.user_id,body,now,now+86400])
        const post=await get("SELECT id,body,created_at,expires_at,? AS public_name FROM posts WHERE id=?",[req.user.public_name,result.id])
        for(const member of await all("SELECT id FROM users WHERE active=1"))io.to("user:"+member.id).emit("wall:post",post)
        res.status(201).json({post})
    }catch(error){next(error)}
})

app.get("/api/posts/:id/replies",requireAuth,async(req,res,next)=>{
    try{
        const post=await get("SELECT p.id FROM posts p JOIN users u ON u.id=p.user_id WHERE p.id=? AND p.expires_at>? AND u.active=1",[Number(req.params.id),Math.floor(Date.now()/1000)])
        if(!post)return res.status(404).json({error:"Post not found."})
        const replies=await all("SELECT r.id,r.body,r.created_at,u.public_name FROM post_replies r JOIN users u ON u.id=r.user_id WHERE r.post_id=? AND u.active=1 ORDER BY r.created_at ASC,r.id ASC LIMIT 100",[post.id])
        res.json({replies})
    }catch(error){next(error)}
})
app.post("/api/posts/:id/replies",requireAuth,postLimit,sameOrigin,async(req,res,next)=>{
    try{
        const post=await get("SELECT p.id,p.user_id,u.public_name FROM posts p JOIN users u ON u.id=p.user_id WHERE p.id=? AND p.expires_at>? AND u.active=1",[Number(req.params.id),Math.floor(Date.now()/1000)])
        if(!post)return res.status(404).json({error:"Post not found."})
        const body=typeof req.body.body==="string"?req.body.body.trim():""
        if(!body||body.length>1000)return res.status(400).json({error:"Replies must contain between 1 and 1000 characters."})
        const stamp=Math.floor(Date.now()/1000)
        const result=await run("INSERT INTO post_replies(post_id,user_id,body,created_at) VALUES(?,?,?,?)",[post.id,req.user.user_id,body,stamp])
        const reply=await get("SELECT r.id,r.body,r.created_at,u.public_name FROM post_replies r JOIN users u ON u.id=r.user_id WHERE r.id=?",[result.id])
        if(post.user_id!==req.user.user_id){
            const payload={postId:post.id,replyId:reply.id,from:reply.public_name,preview:body.slice(0,120)}
            await run("INSERT INTO notifications(user_id,type,payload,created_at) VALUES(?,?,?,?)",[post.user_id,"post_reply",JSON.stringify(payload),stamp])
            io.to("user:"+post.user_id).emit("notification:new",{id:result.id,type:"post_reply",payload,created_at:stamp})
        }
        for(const member of await all("SELECT id FROM users WHERE active=1"))io.to("user:"+member.id).emit("wall:reply",{postId:post.id,reply})
        res.status(201).json({reply})
    }catch(error){next(error)}
})
app.get("/api/notifications",requireAuth,async(req,res,next)=>{
    try{
        const notifications=await all("SELECT id,type,payload,created_at,read_at FROM notifications WHERE user_id=? ORDER BY created_at DESC LIMIT 50",[req.user.user_id])
        const unread=notifications.filter(item=>!item.read_at).length
        res.json({notifications:notifications.map(item=>({...item,payload:JSON.parse(item.payload)})),unread})
    }catch(error){next(error)}
})
app.post("/api/notifications/read",requireAuth,sameOrigin,async(req,res,next)=>{
    try{
        await run("UPDATE notifications SET read_at=? WHERE user_id=? AND read_at IS NULL",[Math.floor(Date.now()/1000),req.user.user_id])
        res.json({success:true})
    }catch(error){next(error)}
})
app.delete("/api/posts/:id",requireAuth,sameOrigin,async(req,res,next)=>{
    try{
        const result=await run("DELETE FROM posts WHERE id=? AND user_id=?",[Number(req.params.id),req.user.user_id])
        if(!result.changes)return res.status(404).json({error:"Post not found."})
        for(const member of await all("SELECT id FROM users WHERE active=1"))io.to("user:"+member.id).emit("wall:delete",{id:Number(req.params.id)})
        res.json({success:true})
    }catch(error){next(error)}
})

app.use("/api",(req,res)=>res.status(404).json({error:"API route not found."}))
app.use((error,req,res,next)=>{
    console.error("[UChat]",error)
    if(res.headersSent)return next(error)
    const status=Number(error.status||error.statusCode)
    if(status===413)return res.status(413).json({error:"Request body is too large."})
    if(status===400)return res.status(400).json({error:"Invalid request body."})
    res.status(500).json({error:"Something went wrong. Please try again."})
})

async function migrateLegacyPasswords(){
    const users=await all("SELECT id,password FROM users")
    for(const user of users){
        if(user.password.startsWith("$argon2"))continue
        const upgraded=await argon2.hash(user.password,{type:argon2.argon2id,memoryCost:19456,timeCost:2,parallelism:1})
        await run("UPDATE users SET password=? WHERE id=?",[upgraded,user.id])
    }
}
async function start(){
    await initializeDatabase()
    await migrateLegacyPasswords()
    attachMessagingSockets(io)
    server.listen(PORT,()=>void ("[UChat] Listening on port "+PORT))
}
start().catch(error=>{console.error("[UChat] Startup failed",error);process.exit(1)})
module.exports={app,server,io}