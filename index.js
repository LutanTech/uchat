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
const SESSION_DAYS=30
const isProduction=process.env.NODE_ENV==="production"
const authLimit=rateLimit({windowMs:15*60*1000,limit:10,standardHeaders:"draft-8",legacyHeaders:false,message:{error:"Too many attempts. Try again later."}})
app.disable("x-powered-by")
app.set("trust proxy",process.env.TRUST_PROXY==="1"?1:false)
app.use(helmet({contentSecurityPolicy:{directives:{"default-src":["'self'"],"script-src":["'self'","https://cdn.tailwindcss.com"],"style-src":["'self'","https://cdnjs.cloudflare.com","https://cdn.tailwindcss.com"],"font-src":["'self'","https://cdnjs.cloudflare.com"],"img-src":["'self'","data:","blob:"],"media-src":["'self'","blob:"],"connect-src":["'self'"],"object-src":["'none'"],"base-uri":["'self'"],"frame-ancestors":["'none'"]}}}))
app.use(express.json({limit:"40mb"}))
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
async function requireAuth(req,res,next){
    try{
        const token=req.cookies?.[COOKIE_NAME]
        if(!token)return res.status(401).json({error:"Sign in required."})
        const session=await get("SELECT s.user_id,u.username,u.public_name,u.protocol_id FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=? AND s.expires_at>? AND u.active=1",[hashToken(token),Math.floor(Date.now()/1000)])
        if(!session)return res.status(401).json({error:"Session expired. Sign in again."})
        req.user=session
        next()
    }catch(error){next(error)}
}
app.use((req,res,next)=>{
    const cookie=req.headers.cookie
    req.cookies={}
    if(cookie){
        for(const name of [COOKIE_NAME]){
            const match=cookie.match(new RegExp("(?:^|;\\s*)"+name+"=([^;]+)"))
            if(match){try{req.cookies[name]=decodeURIComponent(match[1])}catch{}}
        }
    }
    next()
})
app.get("/",(req,res)=>res.sendFile(path.join(__dirname,"public","index.html")))
app.get("/chat",(req,res)=>res.sendFile(path.join(__dirname,"public","chat.html")) )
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
        res.status(201).json({success:true,user:{username,publicName,protocolId:await get("SELECT protocol_id FROM users WHERE id=?",[created.id]).then(row=>row.protocol_id)}})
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
        res.json({success:true,user:{username:user.username,publicName:user.public_name,protocolId:user.protocol_id}})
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

app.get("/api/me",requireAuth,(req,res)=>res.json({user:{username:req.user.username,publicName:req.user.public_name,protocolId:req.user.protocol_id}}))
app.put("/api/profile/username",requireAuth,sameOrigin,async(req,res,next)=>{
    try{
        const publicName=String(req.body.publicName||"").trim().replace(/^@/,"").toLowerCase()
        if(!validUsername(publicName))return res.status(400).json({error:"Use 3 to 24 letters, numbers or underscores."})
        if(await get("SELECT id FROM users WHERE public_name=? COLLATE NOCASE AND id<>?",[publicName,req.user.user_id]))return res.status(409).json({error:"That public username is already taken."})
        await run("UPDATE users SET public_name=? WHERE id=?",[publicName,req.user.user_id])
        res.json({success:true,publicName})
    }catch(error){next(error)}
})

app.use("/api",(req,res)=>res.status(404).json({error:"API route not found."}))
app.use((error,req,res,next)=>{
    console.error("[UChat]",error)
    if(res.headersSent)return next(error)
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