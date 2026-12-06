const express=require("express")
const crypto=require("crypto")
const fs=require("fs")
const path=require("path")
const {rateLimit}=require("express-rate-limit")
const {run,get,all}=require("./database")

const router=express.Router()
const limit=rateLimit({windowMs:60*1000,limit:120,standardHeaders:"draft-8",legacyHeaders:false})
const prekeyFetchLimit=rateLimit({windowMs:60*1000,limit:20,standardHeaders:"draft-8",legacyHeaders:false})
const now=()=>Date.now()
const uploadDirectory=path.resolve(process.env.UPLOAD_DIR||path.join(__dirname,"../uploads"))
const maxEncryptedFileSize=20*1024*1024+16
const fileIdValid=value=>typeof value==="string"&&/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(value)
async function fileSigningSecret(){const row=await get("SELECT value FROM app_secrets WHERE name=?",["file_signing"]);if(!row)throw new Error("File signing key is not configured.");return row.value}
function fileSignature(secret,fileId,conversationId,userId,expires){return crypto.createHmac("sha256",secret).update([fileId,conversationId,userId,expires].join(".")).digest("hex")}
async function fileConversationAccess(conversationId,userId){const members=await all("SELECT user_id FROM conversation_members WHERE conversation_id=?",[conversationId]);if(members.length!==2||!members.some(member=>member.user_id===userId))return false;const other=members.find(member=>member.user_id!==userId);return !await get("SELECT 1 FROM user_blocks WHERE (blocker_user_id=? AND blocked_user_id=?) OR (blocker_user_id=? AND blocked_user_id=?)",[userId,other.user_id,other.user_id,userId])}
const validUserId=value=>typeof value==="string"&&/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(value)
const validDeviceId=value=>Number.isInteger(value)&&value>=1&&value<=5
const validB64=(value,min=1,max=8192)=>{
    if(typeof value!=="string"||value.length<min||value.length>max||value.length%4!==0)return false
    const length=value.length,padding=value.endsWith("==")?2:value.endsWith("=")?1:0,limit=length-padding
    for(let i=0;i<limit;i++){
        const code=value.charCodeAt(i)
        if(!((code>=65&&code<=90)||(code>=97&&code<=122)||(code>=48&&code<=57)||code===43||code===47))return false
    }
    for(let i=limit;i<length;i++)if(value.charCodeAt(i)!==61)return false
    if(padding===2){const code=value.charCodeAt(length-3);if((code===undefined)||((code>=65&&code<=90?code-65:code>=97&&code<=122?code-71:code>=48&&code<=57?code+4:code===43?62:code===47?63:-1)&15)!==0)return false}
    if(padding===1){const code=value.charCodeAt(length-2),n=code>=65&&code<=90?code-65:code>=97&&code<=122?code-71:code>=48&&code<=57?code+4:code===43?62:code===47?63:-1;if(n<0||(n&3)!==0)return false}
    return true
}
const identityTypes=new Set(["aci","pni"])
const prekeyTypes=new Set(["ecPreKey","ecSignedPreKey","kemOneTimePreKey","kemLastResortPreKey"])
const messageTypes=new Set(["ciphertext","prekey_bundle","sender_key","unidentified_sender","retry_request"])
const deliveryClasses=new Set(["user-visible","background-sync","ephemeral"])

function fail(res,status,error){return res.status(status).json({error})}
function identityCommitment(identity){
    const bytes=Buffer.concat([Buffer.from("signal-protocol-js composite identity v1","utf8"),Buffer.from([1,1]),Buffer.from(identity.x25519PublicKey,"base64"),Buffer.from([2]),Buffer.from(identity.ed25519PublicKey,"base64")])
    return crypto.createHash("sha256").update(bytes).digest()
}
function validIdentity(identity){
    return !!identity&&identity.version===1&&validB64(identity.x25519PublicKey,40,64)&&validB64(identity.ed25519PublicKey,40,64)&&Buffer.from(identity.x25519PublicKey,"base64").length===32&&Buffer.from(identity.ed25519PublicKey,"base64").length===32
}
function ownDevice(userId,deviceId){return get("SELECT device_id,registration_id,registered FROM e2ee_devices WHERE user_id=? AND device_id=? AND enabled=1",[userId,deviceId])}
async function accountId(protocolId){if(!validUserId(protocolId))return null;const row=await get("SELECT id FROM users WHERE protocol_id=? AND active=1",[protocolId]);return row?.id??null}
function createE2EERelayRouter({requireAuth,io,sameOrigin}){
    router.use(limit)
    router.use((req,res,next)=>["POST","PUT","DELETE"].includes(req.method)?sameOrigin(req,res,next):next())

    router.post("/e2ee/files",requireAuth,express.raw({type:"application/octet-stream",limit:"21mb"}),async(req,res,next)=>{
        let storagePath
        try{
            const conversationId=typeof req.query.conversationId==="string"?req.query.conversationId:"",userId=req.user.user_id,bytes=req.body
            if(!conversationId||!Buffer.isBuffer(bytes)||!bytes.length||bytes.length>maxEncryptedFileSize)return fail(res,400,"Invalid encrypted image upload.")
            if(!await fileConversationAccess(conversationId,userId))return fail(res,403,"This conversation is unavailable.")
            const fileId=crypto.randomUUID(),storageName=fileId+".bin",sha256=crypto.createHash("sha256").update(bytes).digest("hex")
            await fs.promises.mkdir(uploadDirectory,{recursive:true,mode:0o700})
            storagePath=path.join(uploadDirectory,storageName)
            await fs.promises.writeFile(storagePath,bytes,{flag:"wx",mode:0o600})
            try{await run("INSERT INTO e2ee_files(file_id,conversation_id,uploader_user_id,storage_name,byte_size,sha256,created_at) VALUES(?,?,?,?,?,?,?)",[fileId,conversationId,userId,storageName,bytes.length,sha256,now()])}
            catch(error){await fs.promises.unlink(storagePath).catch(()=>{});throw error}
            res.status(201).json({fileId,size:bytes.length,sha256})
        }catch(error){next(error)}
    })
    router.get("/e2ee/files/:fileId/url",requireAuth,async(req,res,next)=>{
        try{
            const {fileId}=req.params,conversationId=String(req.query.conversationId||""),userId=req.user.user_id
            if(!fileIdValid(fileId)||!conversationId)return fail(res,400,"Invalid file reference.")
            const file=await get("SELECT file_id FROM e2ee_files WHERE file_id=? AND conversation_id=?",[fileId,conversationId])
            if(!file||!await fileConversationAccess(conversationId,userId))return fail(res,404,"Image not found.")
            const expires=now()+5*60*1000,signature=fileSignature(await fileSigningSecret(),fileId,conversationId,userId,expires)
            res.set("Cache-Control","no-store").json({url:"/api/e2ee/files/"+fileId+"/content?conversationId="+encodeURIComponent(conversationId)+"&expires="+expires+"&sig="+signature,expires})
        }catch(error){next(error)}
    })
    router.get("/e2ee/files/:fileId/content",requireAuth,async(req,res,next)=>{
        try{
            const {fileId}=req.params,conversationId=String(req.query.conversationId||""),expires=Number(req.query.expires),signature=String(req.query.sig||""),userId=req.user.user_id
            if(!fileIdValid(fileId)||!conversationId||!Number.isSafeInteger(expires)||expires<=now()||expires>now()+5*60*1000+5000||!/^[0-9a-f]{64}$/i.test(signature))return fail(res,403,"Image access signature is invalid or expired.")
            const expected=Buffer.from(fileSignature(await fileSigningSecret(),fileId,conversationId,userId,expires),"hex"),provided=Buffer.from(signature,"hex")
            if(expected.length!==provided.length||!crypto.timingSafeEqual(expected,provided))return fail(res,403,"Image access signature is invalid or expired.")
            const file=await get("SELECT storage_name,byte_size FROM e2ee_files WHERE file_id=? AND conversation_id=?",[fileId,conversationId])
            if(!file||!await fileConversationAccess(conversationId,userId))return fail(res,404,"Image not found.")
            const storagePath=path.join(uploadDirectory,path.basename(file.storage_name)),stat=await fs.promises.stat(storagePath)
            if(!stat.isFile()||stat.size!==file.byte_size)return fail(res,404,"Image file is unavailable.")
            res.status(200).set({"Content-Type":"application/octet-stream","Content-Length":String(file.byte_size),"Cache-Control":"private, no-store","X-Content-Type-Options":"nosniff"})
            fs.createReadStream(storagePath).on("error",next).pipe(res)
        }catch(error){if(error.code==="ENOENT")return fail(res,404,"Image file is unavailable.");next(error)}
    })

    router.post("/e2ee/devices",requireAuth,async(req,res,next)=>{
        try{
            const userId=String(req.user.user_id)
            const {userId:requestedUserId,deviceType,encryptedDeviceName}=req.body||{}
            if(requestedUserId!==req.user.protocol_id)return fail(res,403,"Account mismatch.")
            if(deviceType!==undefined&&!["desktop","mobile","web","unknown"].includes(deviceType))return fail(res,400,"Invalid device type.")
            if(encryptedDeviceName!==undefined&&!validB64(encryptedDeviceName,4,1024))return fail(res,400,"Invalid encrypted device name.")
            await run("DELETE FROM e2ee_devices WHERE user_id=? AND registered=0 AND created_at<?",[userId,now()-1800000])
            const pending=await get("SELECT device_id FROM e2ee_devices WHERE user_id=? AND enabled=1 AND registered=0 ORDER BY created_at DESC LIMIT 1",[userId])
            if(pending){
                await run("UPDATE e2ee_devices SET device_type=?,encrypted_device_name=?,last_seen_at=? WHERE user_id=? AND device_id=?",[deviceType||"web",encryptedDeviceName||null,now(),userId,pending.device_id])
                return res.status(200).json({deviceId:pending.device_id,reused:true})
            }
            const devices=await all("SELECT device_id FROM e2ee_devices WHERE user_id=? AND enabled=1 ORDER BY device_id",[userId])
            if(devices.length>=1)return fail(res,409,"This account already has an encrypted device. Use its original browser until secure device linking is available.")
            const deviceId=1
            await run("INSERT INTO e2ee_devices(user_id,device_id,device_type,encrypted_device_name,created_at,last_seen_at,enabled,registered) VALUES(?,?,?,?,?,?,1,0)",[userId,deviceId,deviceType||"web",encryptedDeviceName||null,now(),now()])
            res.status(201).json({deviceId})
        }catch(error){next(error)}
    })

    router.get("/e2ee/devices/:userId",requireAuth,async(req,res,next)=>{
        try{
            if(!validUserId(req.params.userId))return fail(res,400,"Invalid account.")
            const targetId=await accountId(req.params.userId)
            if(!targetId)return fail(res,404,"Account not found.")
            const isSelf=req.params.userId===req.user.protocol_id
            const devices=await all("SELECT device_id AS deviceId,device_type AS deviceType,CASE WHEN ?=1 THEN encrypted_device_name ELSE NULL END AS encryptedDeviceName,registration_id AS registrationId,CASE WHEN ?=1 THEN created_at ELSE NULL END AS createdAt,CASE WHEN ?=1 THEN last_seen_at ELSE NULL END AS lastSeenAt,enabled=1 AS enabled,registered=1 AS registered,CASE WHEN device_id=1 THEN 0 ELSE 1 END AS linked FROM e2ee_devices WHERE user_id=? AND enabled=1 AND registered=1 ORDER BY device_id",[isSelf?1:0,isSelf?1:0,isSelf?1:0,targetId])
            res.json({devices})
        }catch(error){next(error)}
    })

    router.delete("/e2ee/devices/:deviceId",requireAuth,async(req,res,next)=>{
        try{
            const deviceId=Number(req.params.deviceId),userId=String(req.user.user_id)
            if(!validDeviceId(deviceId))return fail(res,400,"Invalid device.")
            const device=await ownDevice(userId,deviceId)
            if(!device)return fail(res,404,"Device not found.")
            await run("DELETE FROM e2ee_prekeys WHERE user_id=? AND device_id=?",[userId,deviceId])
            await run("DELETE FROM e2ee_envelopes WHERE target_user_id=? AND target_device_id=?",[userId,deviceId])
            await run("DELETE FROM e2ee_devices WHERE user_id=? AND device_id=?",[userId,deviceId])
            const remaining=await get("SELECT COUNT(*) AS count FROM e2ee_devices WHERE user_id=? AND enabled=1",[userId])
            if(!remaining.count)await run("DELETE FROM e2ee_identities WHERE user_id=?",[userId])
            res.json({success:true})
        }catch(error){next(error)}
    })

    router.put("/e2ee/identity",requireAuth,async(req,res,next)=>{
        try{
            const userId=String(req.user.user_id),{userId:requestedUserId,deviceId,registrationId,identity,identityType="aci"}=req.body||{}
            if(requestedUserId!==req.user.protocol_id)return fail(res,403,"Account mismatch.")
            if(!validDeviceId(deviceId)||!Number.isInteger(registrationId)||registrationId<1||registrationId>65535||!identityTypes.has(identityType)||!validIdentity(identity))return fail(res,400,"Invalid account identity.")
            const device=await ownDevice(userId,deviceId)
            if(!device)return fail(res,404,"Device not found.")
            const canonical=JSON.stringify({version:1,x25519PublicKey:identity.x25519PublicKey,ed25519PublicKey:identity.ed25519PublicKey})
            const current=await get("SELECT identity_json FROM e2ee_identities WHERE user_id=? AND identity_type=?",[userId,identityType])
            if(current&&current.identity_json!==canonical)return fail(res,409,"The account identity already exists and does not match. Identity rotation requires the verified rotation flow.")
            if(!current)await run("INSERT INTO e2ee_identities(user_id,identity_type,identity_json,created_at,updated_at) VALUES(?,?,?,?,?)",[userId,identityType,canonical,now(),now()])
            await run("UPDATE e2ee_devices SET registration_id=?,registered=1,last_seen_at=? WHERE user_id=? AND device_id=?",[registrationId,now(),userId,deviceId])
            res.json({success:true})
        }catch(error){next(error)}
    })

    router.put("/e2ee/identity/rotate",requireAuth,async(req,res,next)=>{
        try{
            const userId=String(req.user.user_id),{userId:requestedUserId,deviceId,registrationId,identity,identityType="aci",expectedCurrentCommitment}=req.body||{}
            if(requestedUserId!==req.user.protocol_id)return fail(res,403,"Account mismatch.")
            if(!validDeviceId(deviceId)||!Number.isInteger(registrationId)||registrationId<1||registrationId>65535||!identityTypes.has(identityType)||!validIdentity(identity)||!validB64(expectedCurrentCommitment,44,44)||Buffer.from(expectedCurrentCommitment,"base64").length!==32)return fail(res,400,"Invalid identity rotation.")
            if(!await ownDevice(userId,deviceId))return fail(res,404,"Device not found.")
            const current=await get("SELECT identity_json FROM e2ee_identities WHERE user_id=? AND identity_type=?",[userId,identityType])
            if(!current)return fail(res,409,"No existing identity is available to rotate.")
            const currentIdentity=JSON.parse(current.identity_json)
            const expected=Buffer.from(expectedCurrentCommitment,"base64"),actual=identityCommitment(currentIdentity)
            if(!crypto.timingSafeEqual(expected,actual))return fail(res,409,"The current identity changed. Reload before rotating.")
            const canonical=JSON.stringify({version:1,x25519PublicKey:identity.x25519PublicKey,ed25519PublicKey:identity.ed25519PublicKey})
            const changed=await run("UPDATE e2ee_identities SET identity_json=?,updated_at=? WHERE user_id=? AND identity_type=? AND identity_json=?",[canonical,now(),userId,identityType,current.identity_json])
            if(changed.changes!==1)return fail(res,409,"The current identity changed during rotation. Reload and retry.")
            await run("UPDATE e2ee_devices SET registration_id=?,registered=1,last_seen_at=? WHERE user_id=? AND device_id=?",[registrationId,now(),userId,deviceId])
            res.json({success:true})
        }catch(error){next(error)}
    })

    router.get("/e2ee/identity/:userId",requireAuth,async(req,res,next)=>{
        try{
            if(!validUserId(req.params.userId))return fail(res,400,"Invalid account.")
            const identityType=identityTypes.has(req.query.type)?req.query.type:"aci"
            const targetId=await accountId(req.params.userId)
            if(!targetId)return res.json({identity:null})
            if(targetId!==req.user.user_id){
                const member=await get("SELECT 1 FROM conversation_members a JOIN conversation_members b ON b.conversation_id=a.conversation_id WHERE a.user_id=? AND b.user_id=? LIMIT 1",[req.user.user_id,targetId])
                if(!member)return fail(res,404,"Identity not found.")
            }
            const row=await get("SELECT identity_json FROM e2ee_identities WHERE user_id=? AND identity_type=?",[targetId,identityType])
            res.json({identity:row?JSON.parse(row.identity_json):null})
        }catch(error){next(error)}
    })

    router.put("/e2ee/prekeys",requireAuth,async(req,res,next)=>{
        try{
            const userId=String(req.user.user_id),{userId:requestedUserId,deviceId,keys,identityType="aci"}=req.body||{}
            if(requestedUserId!==req.user.protocol_id)return fail(res,403,"Account mismatch.")
            if(!validDeviceId(deviceId)||!identityTypes.has(identityType)||!Array.isArray(keys)||keys.length<1||keys.length>250)return fail(res,400,"Invalid prekey batch.")
            if(!(await ownDevice(userId,deviceId))?.registered)return fail(res,404,"Device not found.")
            if(!await get("SELECT 1 FROM e2ee_identities WHERE user_id=? AND identity_type=?",[userId,identityType]))return fail(res,409,"Account identity must be provisioned before prekeys.")
            const stamp=now()
            for(const key of keys){
                if(!key||!prekeyTypes.has(key.type)||!Number.isSafeInteger(key.keyId)||key.keyId<0||key.keyId>2147483647||!validB64(key.publicKey,4,8192)||((key.type==="ecSignedPreKey"||key.type==="kemOneTimePreKey"||key.type==="kemLastResortPreKey")&&!validB64(key.signature,4,256)))return fail(res,400,"Invalid prekey material.")
            }
            for(const key of keys){
                const oneTime=key.type==="ecPreKey"||key.type==="kemOneTimePreKey"
                if(oneTime){
                    await run("INSERT OR IGNORE INTO e2ee_prekeys(user_id,device_id,identity_type,key_type,key_id,public_key,signature,created_at,expires_at) VALUES(?,?,?,?,?,?,?,?,?)",[userId,deviceId,identityType,key.type,key.keyId,key.publicKey,key.signature||null,stamp,stamp+14*86400000])
                }else{
                    await run("DELETE FROM e2ee_prekeys WHERE user_id=? AND device_id=? AND identity_type=? AND key_type=?",[userId,deviceId,identityType,key.type])
                    await run("INSERT INTO e2ee_prekeys(user_id,device_id,identity_type,key_type,key_id,public_key,signature,created_at,expires_at) VALUES(?,?,?,?,?,?,?,?,?)",[userId,deviceId,identityType,key.type,key.keyId,key.publicKey,key.signature||null,stamp,stamp+2*86400000])
                }
            }
            res.json({success:true,accepted:keys.length})
        }catch(error){next(error)}
    })

    router.get("/e2ee/prekeys/:userId/:deviceId",requireAuth,prekeyFetchLimit,async(req,res,next)=>{
        try{
            const {userId}=req.params,deviceId=Number(req.params.deviceId),identityType=identityTypes.has(req.query.type)?req.query.type:"aci"
            if(!validUserId(userId)||!validDeviceId(deviceId))return fail(res,400,"Invalid prekey target.")
            const targetId=await accountId(userId)
            if(!targetId)return res.json({bundle:null})
            if(targetId!==req.user.user_id){
                const member=await get("SELECT 1 FROM conversation_members a JOIN conversation_members b ON b.conversation_id=a.conversation_id WHERE a.user_id=? AND b.user_id=? LIMIT 1",[req.user.user_id,targetId])
                if(!member)return fail(res,404,"Prekey bundle not found.")
            }
            const device=await get("SELECT registration_id FROM e2ee_devices WHERE user_id=? AND device_id=? AND enabled=1 AND registered=1",[targetId,deviceId])
            const identity=await get("SELECT identity_json FROM e2ee_identities WHERE user_id=? AND identity_type=?",[targetId,identityType])
            if(!device||!identity)return res.json({bundle:null})
            const signed=await get("SELECT key_id,public_key,signature FROM e2ee_prekeys WHERE user_id=? AND device_id=? AND identity_type=? AND key_type='ecSignedPreKey' AND expires_at>?",[targetId,deviceId,identityType,now()])
            const lastResort=await get("SELECT key_id,public_key,signature FROM e2ee_prekeys WHERE user_id=? AND device_id=? AND identity_type=? AND key_type='kemLastResortPreKey' AND expires_at>?",[targetId,deviceId,identityType,now()])
            if(!signed)return res.json({bundle:null})
            const consumed=await all("DELETE FROM e2ee_prekeys WHERE rowid IN (SELECT (SELECT p.rowid FROM e2ee_prekeys p WHERE p.user_id=? AND p.device_id=? AND p.identity_type=? AND p.key_type=t.key_type AND p.expires_at>? ORDER BY p.key_id LIMIT 1) FROM (SELECT 'ecPreKey' AS key_type UNION ALL SELECT 'kemOneTimePreKey') t) RETURNING key_type,key_id,public_key,signature",[targetId,deviceId,identityType,now()])
            const ec=consumed.find(key=>key.key_type==="ecPreKey"),kem=consumed.find(key=>key.key_type==="kemOneTimePreKey")
            const bundle={registrationId:device.registration_id,deviceId,identity:JSON.parse(identity.identity_json),ecSignedPreKey:{keyId:signed.key_id,publicKey:signed.public_key,signature:signed.signature},ecOneTimePreKey:ec?{keyId:ec.key_id,publicKey:ec.public_key}:null,kemOneTimePreKey:kem?{keyId:kem.key_id,publicKey:kem.public_key,signature:kem.signature}:null,kemLastResortPreKey:kem?null:lastResort?{keyId:lastResort.key_id,publicKey:lastResort.public_key,signature:lastResort.signature}:null}
            res.json({bundle})
        }catch(error){next(error)}
    })

    router.get("/e2ee/prekeys/:userId/:deviceId/inventory",requireAuth,async(req,res,next)=>{
        try{
            const {userId}=req.params,deviceId=Number(req.params.deviceId),identityType=identityTypes.has(req.query.type)?req.query.type:"aci"
            if(!validUserId(userId)||!validDeviceId(deviceId))return fail(res,400,"Invalid prekey target.")
            const targetId=await accountId(userId)
            if(!targetId)return fail(res,404,"Account not found.")
            if(targetId!==req.user.user_id||!await ownDevice(targetId,deviceId))return fail(res,404,"Device not found.")
            const rows=await all("SELECT key_type,key_id,public_key,created_at,expires_at FROM e2ee_prekeys WHERE user_id=? AND device_id=? AND identity_type=? AND expires_at>?",[targetId,deviceId,identityType,now()])
            const find=type=>rows.find(row=>row.key_type===type)
            const signed=find("ecSignedPreKey"),kem=find("kemLastResortPreKey")
            res.json({ecSignedPreKey:signed?{keyId:signed.key_id,publicKey:signed.public_key,createdAt:signed.created_at,expiresAt:signed.expires_at}:null,kemLastResortPreKey:kem?{keyId:kem.key_id,publicKey:kem.public_key,createdAt:kem.created_at,expiresAt:kem.expires_at}:null,ecOneTimePreKeyCount:rows.filter(row=>row.key_type==="ecPreKey").length,kemOneTimePreKeyCount:rows.filter(row=>row.key_type==="kemOneTimePreKey").length})
        }catch(error){next(error)}
    })

    router.delete("/e2ee/prekeys/:deviceId/kem",requireAuth,async(req,res,next)=>{
        try{
            const deviceId=Number(req.params.deviceId),userId=String(req.user.user_id)
            if(!validDeviceId(deviceId)||!(await ownDevice(userId,deviceId))?.registered)return fail(res,404,"Device not found.")
            const identityType=identityTypes.has(req.body.identityType)?req.body.identityType:"aci"
            const result=await run("DELETE FROM e2ee_prekeys WHERE user_id=? AND device_id=? AND identity_type=? AND key_type='kemOneTimePreKey'",[userId,deviceId,identityType])
            res.json({cleared:result.changes})
        }catch(error){next(error)}
    })

    router.get("/e2ee/envelopes",requireAuth,async(req,res,next)=>{
        try{
            const userId=String(req.user.user_id),deviceId=Number(req.query.deviceId)
            if(!validDeviceId(deviceId)||(await ownDevice(userId,deviceId))?.registered!==1)return fail(res,404,"Device not found.")
            await run("DELETE FROM e2ee_envelopes WHERE expires_at<=?",[now()])
            await run("DELETE FROM e2ee_envelope_dedup WHERE expires_at<=?",[now()])
            const envelopes=await all("SELECT e.id,tu.protocol_id AS targetUserId,e.target_device_id AS targetDeviceId,su.protocol_id AS senderUserId,e.sender_device_id AS senderDeviceId,e.ciphertext,e.message_type AS messageType,e.timestamp,e.delivery_class AS deliveryClass,e.content_hint AS contentHint,e.content_kind AS contentKind,e.client_message_id AS clientMessageId,e.operation_epoch_ms AS operationEpochMilliseconds,e.created_at AS serverTimestamp FROM e2ee_envelopes e JOIN users tu ON tu.id=e.target_user_id JOIN users su ON su.id=e.sender_user_id WHERE e.target_user_id=? AND e.target_device_id=? AND e.expires_at>? ORDER BY e.created_at LIMIT 100",[userId,deviceId,now()])
            res.json({envelopes})
        }catch(error){next(error)}
    })

    router.post("/e2ee/envelopes",requireAuth,async(req,res,next)=>{
        try{
            const senderAccountId=req.user.user_id,senderProtocolId=req.user.protocol_id,body=req.body||{}
            const {targetUserId,senderUserId,targetDeviceId,senderDeviceId,ciphertext,messageType,timestamp,operationEpochMilliseconds,deliveryClass="user-visible",contentHint,contentKind,clientMessageId,recipientRegistrationId,declaredDeviceIds}=body
            const targetAccountId=await accountId(targetUserId)
            const senderDevice=await ownDevice(senderAccountId,senderDeviceId)
            if(senderUserId!==senderProtocolId||!targetAccountId||!validDeviceId(targetDeviceId)||!validDeviceId(senderDeviceId)||!senderDevice?.registered)return fail(res,403,"Invalid sender or recipient device.")
            if(targetAccountId!==senderAccountId){
                const member=await get("SELECT 1 FROM conversation_members a JOIN conversation_members b ON b.conversation_id=a.conversation_id WHERE a.user_id=? AND b.user_id=? LIMIT 1",[senderAccountId,targetAccountId])
                if(!member)return fail(res,404,"Conversation not found.")
                const blocked=await get("SELECT 1 FROM user_blocks WHERE (blocker_user_id=? AND blocked_user_id=?) OR (blocker_user_id=? AND blocked_user_id=?)",[senderAccountId,targetAccountId,targetAccountId,senderAccountId])
                if(blocked)return fail(res,403,"This user is unavailable.")
            }
            const epoch=operationEpochMilliseconds===undefined?timestamp:operationEpochMilliseconds
            if(!messageTypes.has(messageType)||!deliveryClasses.has(deliveryClass)||!validB64(ciphertext,4,32000000)||!Number.isSafeInteger(timestamp)||timestamp<0||!Number.isSafeInteger(epoch)||epoch<now()-86400000||epoch>now()+300000||typeof clientMessageId!=="string"||! /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(clientMessageId))return fail(res,400,"Invalid encrypted envelope.")
            if(contentHint!==undefined&&!(Number.isInteger(contentHint)&&contentHint>=0&&contentHint<=2))return fail(res,400,"Invalid content hint.")
            if(contentKind!==undefined&&!["message","receipt"].includes(contentKind))return fail(res,400,"Invalid content kind.")
            if(declaredDeviceIds!==undefined&&(!Array.isArray(declaredDeviceIds)||declaredDeviceIds.length>5||!declaredDeviceIds.every(validDeviceId)))return fail(res,400,"Invalid declared device set.")
            const target=await get("SELECT registration_id FROM e2ee_devices WHERE user_id=? AND device_id=? AND enabled=1 AND registered=1",[targetAccountId,targetDeviceId])
            if(!target)return fail(res,404,"Recipient device not found.")
            if(recipientRegistrationId!==undefined&&target.registration_id!==recipientRegistrationId)return fail(res,409,"Recipient device registration changed.")
            let deviceSetChecked,needsSync
            if(declaredDeviceIds!==undefined){
                const actual=await all("SELECT device_id FROM e2ee_devices WHERE user_id=? AND enabled=1 AND registered=1 ORDER BY device_id",[targetAccountId])
                const expected=actual.map(row=>row.device_id).filter(id=>targetAccountId!==senderAccountId||id!==senderDeviceId)
                const declared=[...declaredDeviceIds].sort((a,b)=>a-b)
                if(expected.length!==declared.length||expected.some((id,index)=>id!==declared[index]))return fail(res,409,"Recipient device set changed.")
                deviceSetChecked=true
                if(targetAccountId!==senderAccountId){
                    const ownDevices=await all("SELECT device_id FROM e2ee_devices WHERE user_id=? AND enabled=1 AND registered=1",[senderAccountId])
                    needsSync=ownDevices.length>1
                }
            }
            await run("INSERT OR IGNORE INTO e2ee_send_timestamps(sender_user_id,sender_device_id,timestamp,client_message_id,created_at) VALUES(?,?,?,?,?)",[senderAccountId,senderDeviceId,timestamp,clientMessageId,now()])
            const reservation=await get("SELECT client_message_id FROM e2ee_send_timestamps WHERE sender_user_id=? AND sender_device_id=? AND timestamp=?",[senderAccountId,senderDeviceId,timestamp])
            if(!reservation||reservation.client_message_id!==clientMessageId)return fail(res,409,"This send timestamp has already been used.")
            const prior=await get("SELECT envelope_id AS id,server_timestamp AS created_at,expires_at FROM e2ee_envelope_dedup WHERE sender_user_id=? AND sender_device_id=? AND target_user_id=? AND target_device_id=? AND client_message_id=? AND expires_at>?",[senderAccountId,senderDeviceId,targetAccountId,targetDeviceId,clientMessageId,now()])
            if(prior)return res.json({messageId:prior.id,serverTimestamp:prior.created_at,expiresAt:prior.expires_at,duplicate:true,deviceSetChecked})
            const id=crypto.randomUUID(),stamp=now(),expires=stamp+(deliveryClass==="ephemeral"?300000:7*86400000)
            const inserted=await run("INSERT OR IGNORE INTO e2ee_envelopes(id,target_user_id,target_device_id,sender_user_id,sender_device_id,client_message_id,ciphertext,message_type,timestamp,operation_epoch_ms,delivery_class,content_hint,content_kind,declared_device_ids,created_at,expires_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",[id,targetAccountId,targetDeviceId,senderAccountId,senderDeviceId,clientMessageId,ciphertext,messageType,timestamp,epoch,deliveryClass,contentHint??null,contentKind||null,declaredDeviceIds?JSON.stringify(declaredDeviceIds):null,stamp,expires])
            if(!inserted.changes){
                const duplicate=await get("SELECT id,created_at,expires_at FROM e2ee_envelopes WHERE sender_user_id=? AND sender_device_id=? AND target_user_id=? AND target_device_id=? AND client_message_id=?",[senderAccountId,senderDeviceId,targetAccountId,targetDeviceId,clientMessageId])
                if(!duplicate)return fail(res,409,"This encrypted send conflicts with an existing message.")
                return res.json({messageId:duplicate.id,serverTimestamp:duplicate.created_at,expiresAt:duplicate.expires_at,duplicate:true,deviceSetChecked})
            }
            await run("INSERT OR IGNORE INTO e2ee_envelope_dedup(sender_user_id,sender_device_id,target_user_id,target_device_id,client_message_id,envelope_id,server_timestamp,expires_at) VALUES(?,?,?,?,?,?,?,?)",[senderAccountId,senderDeviceId,targetAccountId,targetDeviceId,clientMessageId,id,stamp,expires])
            if(targetAccountId!==senderAccountId&&deliveryClass==="user-visible"&&contentKind!=="receipt"){const conversation=await get("SELECT a.conversation_id FROM conversation_members a JOIN conversation_members b ON b.conversation_id=a.conversation_id WHERE a.user_id=? AND b.user_id=? LIMIT 1",[senderAccountId,targetAccountId]);if(conversation){await run("DELETE FROM hidden_conversations WHERE conversation_id=?",[conversation.conversation_id]);await run("INSERT OR IGNORE INTO conversation_unread(user_id,conversation_id,message_id,created_at) VALUES(?,?,?,?)",[targetAccountId,conversation.conversation_id,clientMessageId,stamp])}}
            const envelope={id,targetUserId,targetDeviceId,senderUserId:senderProtocolId,senderDeviceId,ciphertext,messageType,timestamp,operationEpochMilliseconds:epoch,deliveryClass,contentHint,contentKind,clientMessageId,serverTimestamp:stamp}
            io.to("user:"+targetAccountId).emit("e2ee:envelope",envelope)
            res.status(201).json({messageId:id,serverTimestamp:stamp,expiresAt:expires,deviceSetChecked,needsSync})
        }catch(error){next(error)}
    })

    router.post("/e2ee/envelopes/:id/ack",requireAuth,async(req,res,next)=>{
        try{
            const deviceId=Number(req.body.deviceId),userId=String(req.user.user_id)
            if(!validDeviceId(deviceId))return fail(res,400,"Invalid device.")
            const device=await ownDevice(userId,deviceId)
            if(!device?.registered)return fail(res,404,"Device not found.")
            const result=await run("DELETE FROM e2ee_envelopes WHERE id=? AND target_user_id=? AND target_device_id=?",[req.params.id,userId,deviceId])
            res.json({success:true,deleted:result.changes})
        }catch(error){next(error)}
    })

    return router
}

module.exports={createE2EERelayRouter}
