console.log=()=>{}
console.info=()=>{}
console.debug=()=>{}
console.warn=(...args)=>console.error(...args)
const $=selector=>document.querySelector(selector)
const dialog=$("#authDialog"),authForm=$("#authForm"),postForm=$("#postForm"),postsEl=$("#posts")
let mode="login",currentUser=null,socket=null,signalClient=null,signalRelay=null,signalClose=null,activeConversation=null,activeRecipient=null,activeRecipientProtocolId=null,device=null,activeAesKey=null,messages=[],conversationPeers=new Map(),identityTrusted=false,typingTimer=null,typingIndicatorTimer=null,typingActive=false,typingVisible=false,terminalMode=false,terminalLines=[],terminalLocalLineId=null,terminalSendTimer=null,terminalStopTimer=null,terminalKeyPair=null,terminalKeyReady=null,terminalSharedKey=null,terminalRevision=0
const encoder=new TextEncoder(),decoder=new TextDecoder()
let selectedFiles=[],pendingUploads=[],uploadQueue=[],activeUpload=null,uploadQueueRunning=false,activeGallery=[],activeGalleryIndex=0,historyLoading=false,historyHasMore=true,legacyCursor=null,localCursor=null,historyConversation=null,legacyHasMore=false,historyRequestId=0,incomingRenderTimer=null,cropQueue=[],cropActive=null,cropDrag=null,cropObjectUrl=null
const galleryImages=new Map()
const imageTypes=new Set(["image/jpeg","image/png","image/webp","image/gif","image/avif","image/bmp"])
const videoTypes=new Set(["video/mp4","video/webm","video/ogg"])
const audioTypes=new Set(["audio/mpeg","audio/mp3","audio/wav","audio/ogg","audio/aac","audio/mp4","audio/webm"])
const textTypes=new Set(["text/plain","text/csv","application/json","application/xml","text/xml"])
const extensionTypes={jpg:"image/jpeg",jpeg:"image/jpeg",png:"image/png",gif:"image/gif",webp:"image/webp",avif:"image/avif",bmp:"image/bmp",pdf:"application/pdf",mp4:"video/mp4",webm:"video/webm",ogv:"video/ogg",mp3:"audio/mpeg",wav:"audio/wav",ogg:"audio/ogg",aac:"audio/aac",m4a:"audio/mp4",txt:"text/plain",csv:"text/csv",json:"application/json",xml:"application/xml"}
const fileMime=file=>file?.type?.toLowerCase()||extensionTypes[String(file?.name||"").split(".").pop().toLowerCase()]||"application/octet-stream"
const isImageAttachment=attachment=>imageTypes.has(String(attachment?.type||"").toLowerCase())
const isPreviewableAttachment=attachment=>isImageAttachment(attachment)||attachment?.type==="application/pdf"||videoTypes.has(attachment?.type)||audioTypes.has(attachment?.type)||textTypes.has(attachment?.type)
const fileIcon=type=>type==="application/pdf"?"fa-file-pdf":String(type||"").startsWith("image/")?"fa-file-image":String(type||"").startsWith("video/")?"fa-file-video":String(type||"").startsWith("audio/")?"fa-file-audio":String(type||"").includes("zip")||String(type||"").includes("compressed")?"fa-file-zipper":String(type||"").startsWith("text/")||type==="application/json"?"fa-file-lines":"fa-file"
async function stripImageMetadata(file){if(!["image/jpeg","image/png","image/webp"].includes(file.type))return file;try{const bitmap=await createImageBitmap(file,{imageOrientation:"from-image"}),canvas=document.createElement("canvas");canvas.width=bitmap.width;canvas.height=bitmap.height;const context=canvas.getContext("2d");context.drawImage(bitmap,0,0);bitmap.close?.();const clean=await new Promise(resolve=>canvas.toBlob(resolve,file.type,file.type==="image/jpeg"?0.92:undefined));return clean?new File([clean],file.name,{type:file.type,lastModified:file.lastModified}):file}catch{return file}}
async function createImageThumbnail(file){try{const bitmap=await createImageBitmap(file,{imageOrientation:"from-image"}),scale=Math.min(1,320/Math.max(bitmap.width,bitmap.height)),canvas=document.createElement("canvas");canvas.width=Math.max(1,Math.round(bitmap.width*scale));canvas.height=Math.max(1,Math.round(bitmap.height*scale));canvas.getContext("2d").drawImage(bitmap,0,0,canvas.width,canvas.height);bitmap.close?.();const blob=await new Promise(resolve=>canvas.toBlob(resolve,"image/webp",0.74));if(!blob)throw new Error("Thumbnail encoding failed.");return new File([blob],"thumbnail.webp",{type:"image/webp"})}catch(error){logError("thumbnail-create",error,{type:file.type});return null}}
async function encryptAttachment(file){file=await stripImageMetadata(file);if(file.size>20*1024*1024)throw new Error("Files must be 20 MB or smaller.");const type=fileMime(file),key=await crypto.subtle.generateKey({name:"AES-GCM",length:256},true,["encrypt","decrypt"]),iv=crypto.getRandomValues(new Uint8Array(12)),clear=await file.arrayBuffer(),encrypted=await crypto.subtle.encrypt({name:"AES-GCM",iv},key,clear),rawKey=await crypto.subtle.exportKey("raw",key);return {metadata:{name:file.name.slice(0,255),type,size:file.size,iv:b64(iv),key:b64(rawKey)},bytes:new Uint8Array(encrypted)}}
async function decryptAttachment(attachment,conversationId){if(!attachment||typeof attachment.key!=="string"||typeof attachment.iv!=="string")throw new Error("Invalid encrypted file.");const key=await crypto.subtle.importKey("raw",unb64(attachment.key),{name:"AES-GCM"},false,["decrypt"]);let encrypted;if(typeof attachment.data==="string")encrypted=unb64(attachment.data);else{if(typeof attachment.fileId!=="string"||!conversationId)throw new Error("File reference is missing.");let lastError;for(let attempt=0;attempt<30;attempt++){try{const signed=await api("/api/e2ee/files/"+encodeURIComponent(attachment.fileId)+"/url?conversationId="+encodeURIComponent(conversationId));const response=await fetch(signed.url,{credentials:"same-origin",cache:"no-store"});if(!response.ok){const error=new Error("File could not be fetched ("+response.status+").");error.status=response.status;throw error}encrypted=new Uint8Array(await response.arrayBuffer());lastError=null;break}catch(error){lastError=error;const status=Number(error.status)||Number(String(error.message).match(/\\b(404|408|429|5\\d\\d)\\b/)?.[1])||0;if(status&&![404,408,429].includes(status)&&status<500)throw error;if(attempt===29)throw error;await new Promise(resolve=>setTimeout(resolve,Math.min(1000+attempt*500,5000)))}}if(lastError)throw lastError;if(attachment.sha256){const digest=await crypto.subtle.digest("SHA-256",encrypted),hash=[...new Uint8Array(digest)].map(value=>value.toString(16).padStart(2,"0")).join("");if(hash!==attachment.sha256)throw new Error("File integrity check failed.")}}const clear=await crypto.subtle.decrypt({name:"AES-GCM",iv:unb64(attachment.iv)},key,encrypted);return new Blob([clear],{type:attachment.type||"application/octet-stream"})}
let activeAttachmentUrl=null
const DEFAULT_IMAGE_SRC="data:image/svg+xml,%3Csvg xmlns=%22http://www.w3.org/2000/svg%22 viewBox=%220 0 320 220%22%3E%3Crect width=%22320%22 height=%22220%22 rx=%2216%22 fill=%22%23292538%22/%3E%3Cg fill=%22none%22 stroke=%22%237d788e%22 stroke-width=%226%22 stroke-linecap=%22round%22 stroke-linejoin=%22round%22%3E%3Crect x=%22105%22 y=%2265%22 width=%22110%22 height=%2290%22 rx=%2210%22/%3E%3Ccircle cx=%22142%22 cy=%2297%22 r=%2210%22/%3E%3Cpath d=%22m112 143 28-25 20 17 17-15 31 28%22/%3E%3C/g%3E%3C/svg%3E"
const decryptedImageSources=new Map(),decryptedImageJobs=new Map()
document.addEventListener("error",event=>{const image=event.target;if(image instanceof HTMLImageElement&&image.matches(".gallery-thumb,.message-image")&&!image.dataset.fallback){image.dataset.fallback="1";image.src=DEFAULT_IMAGE_SRC}},true)
function applyDecryptedImageSource(id,src){document.querySelectorAll('[data-image-message="'+CSS.escape(String(id))+'"]').forEach(image=>{image.dataset.fallback="";image.src=src})}
function getDecryptedImageSource(message){const id=String(message.id||message.messageId);if(decryptedImageSources.has(id)){const src=decryptedImageSources.get(id);applyDecryptedImageSource(id,src);return Promise.resolve(src)}if(decryptedImageJobs.has(id))return decryptedImageJobs.get(id);const conversationId=activeConversation,attachment=message.attachment,preview=attachment?.thumbnail?{...attachment,...attachment.thumbnail}:attachment;const job=decryptAttachment(preview,conversationId).then(blob=>{const src=URL.createObjectURL(blob);decryptedImageSources.set(id,src);decryptedImageJobs.delete(id);applyDecryptedImageSource(id,src);return src}).catch(error=>{decryptedImageJobs.delete(id);throw error});decryptedImageJobs.set(id,job);return job}
const imageLoadObserver="IntersectionObserver" in window?new IntersectionObserver(entries=>{for(const entry of entries){if(!entry.isIntersecting)continue;const image=entry.target;imageLoadObserver.unobserve(image);loadVisibleMessageImage(image).catch(error=>logError("attachment-decrypt",error,{messageId:image.dataset.imageMessage}))}},{root:$("#messages"),rootMargin:"160px 0px"}):null
async function loadVisibleMessageImage(image){const id=image.dataset.imageMessage;if(!id||image.dataset.imageLoading||decryptedImageSources.has(id))return;const message=messages.find(item=>String(item.id||item.messageId)===String(id));if(!message?.attachment)return;image.dataset.imageLoading="1";try{const src=await getDecryptedImageSource(message);const galleryKey=image.closest("[data-gallery-key]")?.dataset.galleryKey;if(galleryKey){const gallery=galleryImages.get(galleryKey);const index=gallery?.findIndex(item=>String(item.message?.id||item.message?.messageId)===String(id));if(index>=0)gallery[index].src=src}image.dataset.fallback="";image.src=src}catch(error){image.alt="Unable to decrypt image";throw error}finally{delete image.dataset.imageLoading}}
function observeVisibleImages(){const images=$("#messages")?.querySelectorAll("img[data-image-message]")||[];for(const image of images){const id=image.dataset.imageMessage;if(decryptedImageSources.has(id)){image.src=decryptedImageSources.get(id);continue}if(imageLoadObserver)imageLoadObserver.observe(image);else loadVisibleMessageImage(image).catch(()=>{})}}
function openLocalMessageDatabase(){return new Promise((resolve,reject)=>{const request=indexedDB.open("uchat-e2ee-app",2);request.onupgradeneeded=()=>{const db=request.result;if(!db.objectStoreNames.contains("messages")){const store=db.createObjectStore("messages",{keyPath:"messageId"});store.createIndex("conversationId","conversationId");store.createIndex("conversationReceivedAt",["conversationId","receivedAt"])}else{const store=request.transaction.objectStore("messages");if(!store.indexNames.contains("conversationId"))store.createIndex("conversationId","conversationId");if(!store.indexNames.contains("conversationReceivedAt"))store.createIndex("conversationReceivedAt",["conversationId","receivedAt"])}if(!db.objectStoreNames.contains("keys"))db.createObjectStore("keys")};request.onsuccess=()=>resolve(request.result);request.onerror=()=>reject(request.error)})}
async function clearLocalConversationMessages(conversationId,clearedAt=Date.now()){const db=await openLocalMessageDatabase();await new Promise((resolve,reject)=>{const tx=db.transaction(["messages","keys"],"readwrite"),store=tx.objectStore("messages"),cursor=store.index("conversationId").openKeyCursor(IDBKeyRange.only(conversationId));cursor.onsuccess=()=>{const item=cursor.result;if(item){store.delete(item.primaryKey);item.continue()}};cursor.onerror=()=>reject(cursor.error);tx.objectStore("keys").put(Number(clearedAt)*1000,"cleared:"+conversationId);tx.oncomplete=resolve;tx.onerror=()=>reject(tx.error)});db.close();if(activeConversation===conversationId){for(const url of decryptedImageSources.values())URL.revokeObjectURL(url);decryptedImageSources.clear();decryptedImageJobs.clear();for(const url of fullImageSources.values())URL.revokeObjectURL(url);fullImageSources.clear();fullImageJobs.clear();messages=[];localCursor=null;legacyCursor=null;historyHasMore=true;historyConversation=conversationId}}
async function getLocalConversationClear(conversationId){const db=await openLocalMessageDatabase();const value=await new Promise((resolve,reject)=>{const request=db.transaction("keys","readonly").objectStore("keys").get("cleared:"+conversationId);request.onsuccess=()=>resolve(Number(request.result)||0);request.onerror=()=>reject(request.error)});db.close();return value}
function safeDownloadName(name){return String(name||"download").replace(/[\\/<>:"|?*\x00-\x1f]/g,"_").slice(0,255)||"download"}
function downloadBlob(blob,name){const url=URL.createObjectURL(blob),link=document.createElement("a");link.href=url;link.download=safeDownloadName(name);document.body.append(link);link.click();link.remove();setTimeout(()=>URL.revokeObjectURL(url),60000)}
let attachmentPreviewRequest=0
async function openAttachment(attachment,conversationId){
    const request=++attachmentPreviewRequest,viewer=$("#attachmentViewer"),content=$("#attachmentViewerContent"),title=$("#attachmentViewerTitle"),download=$("#attachmentViewerDownload")
    if(activeAttachmentUrl){URL.revokeObjectURL(activeAttachmentUrl);activeAttachmentUrl=null}
    content.replaceChildren()
    title.textContent=safeDownloadName(attachment.name)
    download.removeAttribute("href")
    const loading=document.createElement("div");loading.className="attachment-preview-loading";loading.textContent="Decrypting preview…";content.append(loading)
    if(!viewer.open)viewer.showModal()
    const blob=await decryptAttachment(attachment,conversationId)
    if(request!==attachmentPreviewRequest||!viewer.open)return
    const bytes=new Uint8Array(await blob.slice(0,4).arrayBuffer())
    let type=String(attachment.type||blob.type||"application/octet-stream").toLowerCase(),name=safeDownloadName(attachment.name)
    if(type==="audio/mp3")type="audio/mpeg"
    const mp3=type==="audio/mpeg"||type==="application/octet-stream"&&((bytes[0]===0x49&&bytes[1]===0x44&&bytes[2]===0x33)||(bytes[0]===0xff&&(bytes[1]&0xe0)===0xe0))
    if(mp3){type="audio/mpeg";if(!/\\.mp3$/i.test(name))name+=".mp3"}
    const previewable=isImageAttachment(attachment)||type==="application/pdf"||videoTypes.has(type)||audioTypes.has(type)||textTypes.has(type)
    if(!previewable){if(request===attachmentPreviewRequest)downloadBlob(blob,name);return}
    const previewBlob=type===blob.type?blob:new Blob([blob],{type}),url=URL.createObjectURL(previewBlob)
    if(request!==attachmentPreviewRequest||!viewer.open){URL.revokeObjectURL(url);return}
    activeAttachmentUrl=url;content.replaceChildren();title.textContent=name;download.href=url;download.download=name
    let node
    if(isImageAttachment(attachment)){node=document.createElement("img");node.alt=name;node.src=url}
    else if(type==="application/pdf"){node=document.createElement("iframe");node.src=url;node.title=name;node.setAttribute("sandbox","allow-same-origin")}
    else if(videoTypes.has(type)){node=document.createElement("video");node.src=url;node.controls=true;node.playsInline=true;node.preload="auto"}
    else if(audioTypes.has(type)){node=document.createElement("audio");node.src=url;node.controls=true;node.preload="auto";node.autoplay=true}
    else{node=document.createElement("pre");node.textContent=await blob.text()}
    if(request!==attachmentPreviewRequest||!viewer.open){URL.revokeObjectURL(url);return}
    node.className="attachment-preview-content";content.append(node)
    if(node instanceof HTMLMediaElement){node.load();if(audioTypes.has(type))node.play().catch(()=>{})}
}
$("#attachmentViewer")?.addEventListener("close",()=>{attachmentPreviewRequest++;if(activeAttachmentUrl)URL.revokeObjectURL(activeAttachmentUrl);activeAttachmentUrl=null;$("#attachmentViewerContent")?.replaceChildren()})
$("#attachmentViewer")?.addEventListener("click",event=>{if(event.target===event.currentTarget||event.target.closest("[data-close-attachment-viewer]"))event.currentTarget.close()})
const b64=buffer=>btoa(String.fromCharCode(...new Uint8Array(buffer)))
const unb64=value=>Uint8Array.from(atob(value),char=>char.charCodeAt(0))
function escapeHTML(value){return String(value).replace(/[&<>"']/g,char=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[char]))}
function logError(scope,error,details={}){console.error("[UChat]["+scope+"]",error instanceof Error?{name:error.name,message:error.message,stack:error.stack,...details}:{error,...details})}
window.addEventListener("error",event=>logError("window",event.error||event.message,{filename:event.filename,lineno:event.lineno,colno:event.colno}))
window.addEventListener("unhandledrejection",event=>logError("unhandled-rejection",event.reason))
function toast(message){const el=$("#toast");el.textContent=message;el.classList.add("show");setTimeout(()=>el.classList.remove("show"),2400)}
async function api(url,options={}){const method=(options.method||"GET").toUpperCase();try{void ("[UChat][API] Request",method,url);const response=await fetch(url,{credentials:"same-origin",headers:{"Content-Type":"application/json",...(options.headers||{})},...options});const raw=await response.text();let data;try{data=raw?JSON.parse(raw):{}}catch(error){logError("api-json",error,{method,url,status:response.status,response:raw.slice(0,2000)});throw new Error("Server returned invalid JSON ("+response.status+").")}if(!response.ok){const error=new Error(data.error||"Request failed ("+response.status+").");error.status=response.status;if(!(url==="/api/me"&&response.status===401))logError("api",error,{method,url,status:response.status,response:data});throw error}void ("[UChat][API] Success",method,url,response.status);return data}catch(error){if(!(url==="/api/me"&&error.status===401))logError("api-network",error,{method,url});throw error}}
function openVault(){return new Promise((resolve,reject)=>{const request=indexedDB.open("uchat-vault",1);request.onupgradeneeded=()=>{const db=request.result;if(!db.objectStoreNames.contains("device"))db.createObjectStore("device");if(!db.objectStoreNames.contains("conversationKeys"))db.createObjectStore("conversationKeys")};request.onsuccess=()=>resolve(request.result);request.onerror=()=>reject(request.error)})}
async function vaultGet(store,key){const db=await openVault();return new Promise((resolve,reject)=>{const request=db.transaction(store).objectStore(store).get(key);request.onsuccess=()=>resolve(request.result);request.onerror=()=>reject(request.error)})}
async function vaultPut(store,key,value){const db=await openVault();return new Promise((resolve,reject)=>{const request=db.transaction(store,"readwrite").objectStore(store).put(value,key);request.onsuccess=()=>resolve();request.onerror=()=>reject(request.error)})}
async function fingerprint(jwk){const bytes=await crypto.subtle.digest("SHA-256",encoder.encode(JSON.stringify({e:jwk.e,kty:jwk.kty,n:jwk.n})));return [...new Uint8Array(bytes)].slice(0,8).map(x=>x.toString(16).padStart(2,"0")).join(":")}
async function setupDevice(){
    if(!window.crypto?.subtle||!window.indexedDB)return
    device=await vaultGet("device","identity")
    const bound=await vaultGet("device","account")
    if(device){
        if(bound===currentUser.protocolId)return
        if(bound)return device=null
        try{
            const remote=await api("/api/keys/"+encodeURIComponent(currentUser.publicName))
            if(await fingerprint(remote.publicKey)!==await fingerprint(device.publicJwk))return device=null
            await vaultPut("device","account",currentUser.protocolId)
            return
        }catch{return device=null}
    }
    const pair=await crypto.subtle.generateKey({name:"RSA-OAEP",modulusLength:3072,publicExponent:new Uint8Array([1,0,1]),hash:"SHA-256"},false,["encrypt","decrypt"])
    const publicJwk=await crypto.subtle.exportKey("jwk",pair.publicKey)
    publicJwk.alg="RSA-OAEP-256"
    const fresh={privateKey:pair.privateKey,publicKey:pair.publicKey,publicJwk}
    try{await api("/api/keys/me",{method:"PUT",body:JSON.stringify({publicKey:publicJwk})})}
    catch(error){if(error.message.includes("already has a device key"))return;throw error}
    device=fresh
    await vaultPut("device","identity",device)
    await vaultPut("device","account",currentUser.protocolId)
}
async function setupSignal(){
    void ("[UChat][E2EE] Initializing Signal Protocol",{protocolId:currentUser?.protocolId,socketConnected:!!socket?.connected,bundleLoaded:!!window.UChatE2EE?.createUChatE2EE})
    if(!window.UChatE2EE?.createUChatE2EE)throw new Error("The Signal Protocol browser bundle is missing. Run npm install to build it.")
    const result=await window.UChatE2EE.createUChatE2EE(currentUser.protocolId,socket,async message=>{
        void ("[UChat][E2EE] Decrypted incoming envelope",{senderId:message?.senderId,messageId:message?.messageId})
        let payload
        try{payload=typeof message.content==="string"?JSON.parse(message.content):message.content}catch(error){logError("incoming-payload-parse",error,{messageId:message?.messageId,contentType:typeof message?.content,contentLength:typeof message?.content==="string"?message.content.length:null});return}
        if(payload?.dataMessage&&typeof payload.dataMessage==="object")payload=payload.dataMessage
        if(!payload||typeof payload.body!=="string"||typeof payload.conversationId!=="string"||(!payload.body&&!payload.attachment)){
            console.error("[UChat][E2EE] Decrypted message has an invalid application payload",{messageId:message?.messageId,contentType:typeof message?.content,contentLength:typeof message?.content==="string"?message.content.length:null,payloadType:typeof payload,payloadKeys:payload&&typeof payload==="object"?Object.keys(payload).join(","): "",nestedKeys:payload&&typeof payload==="object"?JSON.stringify(Object.fromEntries(Object.entries(payload).filter(([,value])=>value&&typeof value==="object"&&!Array.isArray(value)).map(([key,value])=>[key,Object.keys(value)]))):null,hasBody:typeof payload?.body==="string",conversationIdType:typeof payload?.conversationId})
            return
        }
        let expectedSender=conversationPeers.get(payload.conversationId)
        if(!expectedSender){
            try{await loadConversations();expectedSender=conversationPeers.get(payload.conversationId)}
            catch(error){logError("incoming-conversation-refresh",error,{conversationId:payload.conversationId,messageId:message?.messageId});return}
        }
        if(expectedSender!==message.senderId){
            console.error("[UChat][E2EE] Decrypted message rejected by conversation membership check",{messageId:message?.messageId,conversationId:payload.conversationId,senderId:message?.senderId,expectedSender:expectedSender||null})
            return
        }
        const receivedAt=(Number.isSafeInteger(Number(payload.sentAt))&&Number(payload.sentAt)>=1577836800000&&Number(payload.sentAt)<Date.now()+300000)?Number(payload.sentAt):Date.now()
        if(receivedAt<=await getLocalConversationClear(payload.conversationId))return
        let saved
        try{saved=await window.UChatE2EE.saveAppMessage({...message,receivedAt,conversationId:payload.conversationId,content:payload,is_mine:false})}catch(error){logError("incoming-local-save",error,{messageId:message?.messageId,conversationId:payload.conversationId});throw error}
        if(activeConversation===saved.conversationId&&!messages.some(item=>item.id===saved.messageId)){
            messages.push({...saved,id:saved.messageId,body:saved.body,is_mine:false})
            scheduleMessagesRender()
            api("/api/conversations/"+saved.conversationId+"/read",{method:"POST",body:"{}"}).then(()=>loadConversations()).catch(()=>{})
            refreshSafetyNumber().catch(()=>{})
        }
        loadConversations().catch(()=>{})
    })
    signalClient=result.client
    signalRelay=result.relay
    signalClose=result.close
    void ("[UChat][E2EE] Signal Protocol client initialized")
    try{
        await loadConversations()
        signalClient.startRelaySubscription()
    }catch(error){
        logError("e2ee-startup",error,{protocolId:currentUser?.protocolId})
        await signalClose?.()
        signalClose=null
        signalClient=null
        signalRelay=null
        throw error
    }
}
function setUser(user){document.body.classList.toggle("authenticated",!!user);currentUser=user;const identity=$("#identity");if(identity)identity.textContent=user?"@"+user.publicName:"Account";const profile=$("#profileMenuButton");if(profile)profile.hidden=!user;const logout=$("#logout");if(logout)logout.hidden=!user;const auth=$("#openAuth");if(auth)auth.hidden=!!user;const activity=$("#notificationButton");if(activity)activity.hidden=!user;const panel=$("#notificationPanel");if(panel)panel.hidden=true;const menu=$("#profileMenu");if(menu)menu.hidden=true;const form=$("#profileUsername");if(form&&user)form.value=user.publicName;const handle=$("#overlayPublicHandle");if(handle)handle.textContent=user?"@"+user.publicName:"@username";postForm.hidden=!user;$("#wallHint").hidden=!!user;if(!user){$("#wallHint").textContent="Sign in to view the community wall and join the conversation.";postsEl.innerHTML='<div class="empty">The community wall is for signed in members.</div>'}const chat=$("#chat");if(chat)chat.hidden=!user}
function setMode(next){mode=next;const registering=mode==="register",group=$("#publicUsernameGroup"),publicInput=$("#publicUsername");$("#authTitle").textContent=registering?"Create your account":"Sign in";$("#authDescription").textContent=registering?"Choose your private login and public usernames.":"Use your private login username and password.";$("#authSubmit").textContent=registering?"Create account":"Sign in";$("#password").autocomplete=registering?"new-password":"current-password";if(group)group.hidden=!registering;if(publicInput)publicInput.required=registering;$("#switchAuth").textContent=registering?"Sign in instead":"Create an account";$("#authError").textContent=""}
function timeAgo(timestamp){const seconds=Math.max(0,Math.floor(Date.now()/1000)-timestamp);if(seconds<60)return "just now";if(seconds<3600)return Math.floor(seconds/60)+"m ago";if(seconds<86400)return Math.floor(seconds/3600)+"h ago";return "expired"}
function renderPosts(posts){if(!posts.length){postsEl.innerHTML='<div class="wall-empty"><span class="wall-empty-icon"><i class="fas fa-comments"></i></span><strong>The wall is quiet</strong><span>Start the conversation. Your post will be visible to signed in members for 24 hours.</span></div>';return}postsEl.innerHTML=posts.map(post=>{const own=currentUser&&currentUser.publicName===post.public_name,initial=escapeHTML(String(post.public_name||"?").trim().charAt(0).toUpperCase());return '<article class="post" data-post="'+Number(post.id)+'"><div class="post-head"><span class="post-avatar" aria-hidden="true">'+initial+'</span><div class="post-author"><strong class="post-name">'+escapeHTML(post.public_name)+'</strong><span class="post-time">'+timeAgo(post.created_at)+'</span></div>'+(own?'<span class="post-you">You</span>':'')+'</div><p class="post-body">'+escapeHTML(post.body)+'</p><div class="post-actions"><button type="button" class="post-action" data-replies="'+Number(post.id)+'"><i class="far fa-comment"></i><span>Replies</span></button>'+(!own?'<button type="button" class="post-action" data-private-reply="'+escapeHTML(post.public_name)+'" data-post-id="'+Number(post.id)+'"><i class="fas fa-paper-plane"></i><span>Message privately</span></button>':'<button type="button" class="post-action post-action-danger" data-delete="'+Number(post.id)+'"><i class="far fa-trash-alt"></i><span>Delete</span></button>')+'</div><div class="post-replies" id="post-replies-'+Number(post.id)+'" hidden></div></article>'}).join("")}
async function loadPosts(){if(!currentUser){postsEl.innerHTML='<div class="empty">The community wall is for signed in members.</div>';return}try{const data=await api("/api/posts");renderPosts(data.posts)}catch(error){postsEl.innerHTML='<div class="empty">Could not load the wall.</div>'}}
async function refreshPostReplies(id){const box=$("#post-replies-"+id);if(!box)return;box.hidden=false;box.innerHTML='<div class="empty">Loading replies…</div>';try{const data=await api("/api/posts/"+id+"/replies");box.innerHTML=data.replies.map(reply=>'<div class="post-reply"><strong>'+escapeHTML(reply.public_name)+'</strong><p>'+escapeHTML(reply.body)+'</p></div>').join("")+'<form class="reply-form" data-reply-form="'+id+'"><input name="body" maxlength="1000" placeholder="Write a public reply…" required><button class="button" type="submit">Reply</button></form>'}catch(error){box.textContent=error.message}}
async function togglePostReplies(id){const box=$("#post-replies-"+id);if(!box)return;if(!box.hidden){box.hidden=true;return}await refreshPostReplies(id)}
async function privatePostReply(publicName,postId){window.location.href="/chat?reply="+encodeURIComponent(publicName)+"&post="+encodeURIComponent(postId)}
async function loadConversations(){const el=$("#conversationList");if(!el)return;const data=await api("/api/conversations");for(const conversation of data.conversations){if(conversation.cleared_at){const localClear=await getLocalConversationClear(conversation.id);if(conversation.cleared_at*1000>localClear)await clearLocalConversationMessages(conversation.id,conversation.cleared_at)}}conversationPeers=new Map(data.conversations.map(item=>[item.id,item.recipient_protocol_id]));if(!data.conversations.length){el.innerHTML='<div class="empty">No conversations yet. Search for a username above.</div>';return}el.innerHTML=data.conversations.map(c=>'<div class="conversation-row"><button class="conversation-item '+(activeConversation===c.id?"active":"")+'" data-conversation="'+c.id+'" data-protocol="'+escapeHTML(c.recipient_protocol_id)+'"><strong>'+escapeHTML(c.recipient_public_name)+'</strong><small>'+(c.last_message_at?"Last message "+timeAgo(c.last_message_at):"Start a conversation")+'</small></button>'+(c.unread_count?'<span class="unread-badge">'+c.unread_count+'</span>':"")+'<div class="conversation-options"><button class="conversation-menu-trigger" type="button" data-chat-menu aria-label="Chat options" aria-haspopup="menu" aria-expanded="false"><i class="fas fa-ellipsis-vertical"></i></button><div class="conversation-context-menu" role="menu" hidden><button type="button" role="menuitem" data-block-conversation="'+c.id+'" data-recipient="'+escapeHTML(c.recipient_public_name)+'"><i class="fas fa-ban"></i> Block user</button><button type="button" role="menuitem" class="danger" data-delete-conversation="'+c.id+'"><i class="fas fa-trash"></i> Delete conversation</button></div></div></div>').join("");return data.conversations}
async function findUsers(query){const data=await api("/api/users/search?q="+encodeURIComponent(query));const el=$("#searchResults");el.innerHTML=data.users.length?data.users.map(user=>'<button class="user-result" data-user="'+escapeHTML(user.publicName)+'"><strong>'+escapeHTML(user.publicName)+'</strong><small>Start a conversation</small></button>').join(""):'<div class="empty">No matching usernames.</div>'}
async function createConversation(publicName){const data=await api("/api/conversations",{method:"POST",body:JSON.stringify({publicName})});await loadConversations();await openConversation(data.conversation.id,data.conversation.recipient.publicName,data.conversation.recipient.protocolId)}
async function getConversationKey(conversationId,recipient){
    const cached=await vaultGet("conversationKeys",conversationId);if(cached)return cached
    const own=await api("/api/conversations/"+conversationId+"/key-envelope")
    if(own.envelope){const raw=await crypto.subtle.decrypt({name:"RSA-OAEP"},device.privateKey,unb64(own.envelope));const key=await crypto.subtle.importKey("raw",raw,{name:"AES-GCM"},false,["encrypt","decrypt"]);await vaultPut("conversationKeys",conversationId,key);return key}
    if(own.initialized)throw new Error("This device has no key for this conversation. Restore the original device key to continue.")
    const remote=await api("/api/keys/"+encodeURIComponent(recipient))
    const remoteKey=await crypto.subtle.importKey("jwk",remote.publicKey,{name:"RSA-OAEP",hash:"SHA-256"},false,["encrypt"])
    const shared=await crypto.subtle.generateKey({name:"AES-GCM",length:256},true,["encrypt","decrypt"])
    const raw=await crypto.subtle.exportKey("raw",shared)
    const ownEnvelope=b64(await crypto.subtle.encrypt({name:"RSA-OAEP"},device.publicKey,raw))
    const remoteEnvelope=b64(await crypto.subtle.encrypt({name:"RSA-OAEP"},remoteKey,raw))
    try{await api("/api/conversations/"+conversationId+"/key-envelopes",{method:"PUT",body:JSON.stringify({envelopes:[{publicName:currentUser.publicName,envelope:ownEnvelope},{publicName:recipient,envelope:remoteEnvelope}]})})}
    catch(error){const retry=await api("/api/conversations/"+conversationId+"/key-envelope");if(!retry.envelope)throw error;const restored=await crypto.subtle.decrypt({name:"RSA-OAEP"},device.privateKey,unb64(retry.envelope));const key=await crypto.subtle.importKey("raw",restored,{name:"AES-GCM"},false,["encrypt","decrypt"]);await vaultPut("conversationKeys",conversationId,key);return key}
    const key=await crypto.subtle.importKey("raw",raw,{name:"AES-GCM"},false,["encrypt","decrypt"]);await vaultPut("conversationKeys",conversationId,key);return key
}
async function encryptMessage(text){const iv=crypto.getRandomValues(new Uint8Array(12));const encrypted=await crypto.subtle.encrypt({name:"AES-GCM",iv},activeAesKey,encoder.encode(text));return {ciphertext:b64(encrypted),nonce:b64(iv),protocolVersion:"uchat-aesgcm-v1"}}
async function decryptMessage(message){try{const clear=await crypto.subtle.decrypt({name:"AES-GCM",iv:unb64(message.nonce)},activeAesKey,unb64(message.ciphertext));return decoder.decode(clear)}catch{return "[Unable to decrypt this message]"}}
function renderUploadBubble(tasks){
    const key="upload-"+tasks[0].batchId,total=tasks.reduce((sum,task)=>sum+task.file.size,0),done=tasks.reduce((sum,task)=>sum+task.file.size*(task.progress||0)/100,0),progress=total?Math.round(done/total*100):0,failed=tasks.filter(task=>task.status==="failed"||task.status==="cancelled").length,locked=tasks.some(task=>task.status==="cancelling"||task.status==="saving"||task.status==="sending"),active=tasks.some(task=>!["sent","failed","cancelled"].includes(task.status)),images=tasks.every(task=>isImageAttachment({type:fileMime(task.file)}))
    let content
    if(images){const visible=tasks.slice(0,4),tiles=visible.map((task,index)=>'<button type="button" class="image-grid-item upload-grid-item" data-gallery-key="'+key+'" data-gallery-index="'+index+'" aria-label="View '+escapeHTML(task.file.name)+'"><img class="gallery-thumb" src="'+escapeHTML(task.previewUrl)+'" alt="'+escapeHTML(task.file.name)+'">'+(index===3&&tasks.length>4?'<span class="image-grid-more">+'+(tasks.length-4)+'</span>':"")+'</button>').join("");galleryImages.set(key,tasks.map(task=>({src:task.previewUrl,alt:task.file.name,pendingTask:task})));content='<div class="image-grid upload-batch-grid">'+tiles+'</div>'}
    else{content='<div class="upload-file-list">'+tasks.map(task=>'<div class="upload-file-row"><span class="message-file-icon"><i class="fas '+fileIcon(fileMime(task.file))+'"></i></span><span class="upload-file-name">'+escapeHTML(task.file.name)+'</span><small>'+(task.status==="sent"?"Sent":task.status==="failed"?"Failed":task.status==="cancelled"?"Cancelled":Math.round(task.progress||0)+"%")+'</small></div>').join("")+'</div>'}
    return '<article class="message pending-image-batch mine" data-upload-batch="'+tasks[0].batchId+'">'+content+'<div class="upload-batch-progress"><div class="upload-batch-track"><progress max="100" value="'+progress+'" aria-label="Upload progress"></progress></div><strong>'+progress+'%</strong><button type="button" data-upload-batch-action="'+(active?"cancel":"retry")+'" data-batch-id="'+tasks[0].batchId+'" '+(locked?"disabled":"")+' aria-label="'+(active?"Cancel uploads":"Retry failed uploads")+'"><i class="fas '+(active?"fa-xmark":"fa-rotate-right")+'"></i></button></div><small class="pending-image-name">'+tasks.length+' files · '+(failed?failed+' need attention':active?"Uploading files":"Upload complete")+'</small></article>'
}
function updateUploadBubble(task){const batch=pendingUploads.filter(item=>item.batchId===task.batchId);const bubble=$("#messages [data-upload-batch='"+CSS.escape(task.batchId)+"']");if(!bubble)return;const total=batch.reduce((sum,item)=>sum+item.file.size,0),done=batch.reduce((sum,item)=>sum+item.file.size*(item.progress||0)/100,0),progress=total?Math.round(done/total*100):0,bar=bubble.querySelector(".upload-batch-track progress"),label=bubble.querySelector(".upload-batch-progress strong"),button=bubble.querySelector("[data-upload-batch-action]");if(bar)bar.value=progress;if(label)label.textContent=progress+"%";if(button){const active=batch.some(item=>!["sent","failed","cancelled"].includes(item.status)),locked=batch.some(item=>item.status==="cancelling"||item.status==="saving"||item.status==="sending");button.disabled=locked;button.dataset.uploadBatchAction=active?"cancel":"retry";button.innerHTML='<i class="fas '+(active?"fa-xmark":"fa-rotate-right")+'"></i>'}const note=bubble.querySelector(".pending-image-name"),failed=batch.filter(item=>item.status==="failed"||item.status==="cancelled").length;if(note)note.textContent=batch.length+" files · "+(failed?failed+" need attention":batch.every(item=>item.status==="sent")?"Upload complete":"Uploading files");if(task.previewUrl&&activeGallery.length&&activeGallery[activeGalleryIndex]?.pendingTask===task)showGalleryImage()}
function scheduleMessagesRender(){clearTimeout(incomingRenderTimer);incomingRenderTimer=setTimeout(()=>{incomingRenderTimer=null;renderMessages()},220)}
function renderTypingIndicator(){const el=$("#messages");if(!el||terminalMode)return;let bubble=el.querySelector(".typing-bubble");if(typingVisible&&!bubble){bubble=document.createElement("div");bubble.className="message typing-bubble";bubble.setAttribute("aria-label","Typing");bubble.innerHTML="<i></i><i></i><i></i>";el.appendChild(bubble)}else if(!typingVisible&&bubble)bubble.remove();if(typingVisible)el.scrollTop=el.scrollHeight}
function renderTerminalLines(){const el=$("#terminalLines");if(!el)return;el.replaceChildren();for(const line of terminalLines){const row=document.createElement("div");row.className="terminal-line"+(line.mine?" mine":"")+(line.active?" active":"")+(line.system?" terminal-system":"");if(!line.system){const name=document.createElement("span");name.className="terminal-name";name.textContent=line.mine?(currentUser?.publicName||"You"):line.name;row.append(name)}const text=document.createElement("span");text.className="terminal-text";text.textContent=line.text||"";row.append(text);if(line.active){const cursor=document.createElement("i");cursor.className="terminal-cursor";row.append(cursor)}el.append(row)}el.scrollTop=el.scrollHeight}
function clearTerminal(){clearTimeout(terminalSendTimer);clearTimeout(terminalStopTimer);terminalLines=[];terminalLocalLineId=null;renderTerminalLines()}
function startTerminalKeys(){terminalSharedKey=null;terminalKeyReady=(async()=>{terminalKeyPair=await crypto.subtle.generateKey({name:"ECDH",namedCurve:"P-256"},false,["deriveKey"]);if(socket?.connected&&activeConversation)socket.emit("terminal:hello",{conversationId:activeConversation,publicKey:await crypto.subtle.exportKey("jwk",terminalKeyPair.publicKey)})})();return terminalKeyReady}
async function receiveTerminalHello(data){if(!terminalMode)setTerminalMode(true);await terminalKeyReady;if(!terminalKeyPair)return;const publicKey=await crypto.subtle.importKey("jwk",data.publicKey,{name:"ECDH",namedCurve:"P-256"},false,[]);terminalSharedKey=await crypto.subtle.deriveKey({name:"ECDH",public:publicKey},terminalKeyPair.privateKey,{name:"AES-GCM",length:256},false,["encrypt","decrypt"]);if(!data.reply&&socket?.connected&&activeConversation===data.conversationId)socket.emit("terminal:hello",{conversationId:data.conversationId,publicKey:await crypto.subtle.exportKey("jwk",terminalKeyPair.publicKey),reply:true});if($("#messageInput").value)sendTerminalDraft()}
async function transmitTerminalDraft(){if(!terminalMode||!terminalSharedKey||!socket?.connected||!activeConversation)return;const text=$("#messageInput").value.slice(0,4000);if(!text)return;const iv=crypto.getRandomValues(new Uint8Array(12)),revision=++terminalRevision,ciphertext=await crypto.subtle.encrypt({name:"AES-GCM",iv},terminalSharedKey,encoder.encode(text));socket.emit("terminal:input",{conversationId:activeConversation,lineId:terminalLocalLineId,revision,iv:b64(iv),ciphertext:b64(ciphertext)})}
function sendTerminalDraft(){if(!terminalMode||!activeConversation||!socket?.connected)return;const text=$("#messageInput").value.slice(0,4000);if(text.trim()==="-clear"){clearTimeout(terminalSendTimer);clearTimeout(terminalStopTimer);if(terminalLocalLineId)terminalLines=terminalLines.filter(item=>item.id!==terminalLocalLineId);terminalLocalLineId=null;renderTerminalLines();return}if(!terminalLocalLineId&&!text)return;if(!terminalLocalLineId){terminalLocalLineId=crypto.randomUUID();terminalLines.push({id:terminalLocalLineId,mine:true,name:currentUser?.publicName||"You",text:"",active:true})}const line=terminalLines.find(item=>item.id===terminalLocalLineId);if(line){line.text=text;line.active=!!text;terminalLines=terminalLines.filter(item=>item.id!==line.id);terminalLines.push(line);renderTerminalLines()}clearTimeout(terminalSendTimer);clearTimeout(terminalStopTimer);if(text){terminalSendTimer=setTimeout(()=>transmitTerminalDraft().catch(error=>logError("terminal-encrypt",error)),55);terminalStopTimer=setTimeout(stopTerminalDraft,1300)}else if(line){line.active=false;renderTerminalLines()}}
function stopTerminalDraft(){clearTimeout(terminalSendTimer);clearTimeout(terminalStopTimer);if(terminalLocalLineId&&socket?.connected&&activeConversation)socket.emit("terminal:stop",{conversationId:activeConversation,lineId:terminalLocalLineId});const line=terminalLines.find(item=>item.id===terminalLocalLineId);if(line)line.active=false;renderTerminalLines()}
async function commitTerminalLine(){const input=$("#messageInput"),value=input.value.trim();if(value==="-clear"){clearTerminal(true);input.value="";return}if(!terminalLocalLineId){input.value="";return}clearTimeout(terminalSendTimer);clearTimeout(terminalStopTimer);await transmitTerminalDraft();const id=terminalLocalLineId,line=terminalLines.find(item=>item.id===id);if(line){line.text=input.value;line.active=false;line.committed=true;terminalLines=terminalLines.filter(item=>item.id!==id);terminalLines.push(line)}if(socket?.connected&&activeConversation)socket.emit("terminal:commit",{conversationId:activeConversation,lineId:id});terminalLocalLineId=null;input.value="";renderTerminalLines()}
function clearTerminal(notify=false){clearTimeout(terminalSendTimer);clearTimeout(terminalStopTimer);terminalLines=[];terminalLocalLineId=null;renderTerminalLines();if(notify&&socket?.connected&&activeConversation)socket.emit("terminal:clear",{conversationId:activeConversation})}
function setTerminalMode(enabled){terminalMode=!!enabled;if(socket?.connected&&activeConversation)socket.emit("terminal:presence",{conversationId:activeConversation,active:terminalMode});$("#messages").hidden=terminalMode;$("#liveTerminal").hidden=!terminalMode;$("#terminalModeButton")?.classList.toggle("active",terminalMode);$("#terminalModeButton")?.setAttribute("aria-pressed",String(terminalMode));$("#messageInput").placeholder=terminalMode?"Type live… nothing is sent or saved":"Type a message…";$("#messageForm button[type=submit]").innerHTML=terminalMode?'<i class="fas fa-stop"></i>':'<i class="fas fa-paper-plane"></i>';if(!terminalMode){stopTerminalDraft();terminalKeyPair=null;terminalKeyReady=null;terminalSharedKey=null;clearTerminal()}else{stopTyping();terminalRevision=0;startTerminalKeys().catch(error=>{logError("terminal-keys",error);setTerminalMode(false)});renderTerminalLines();$("#messageInput").focus()}}
function renderMessages(){
    const el=$("#messages")
    messages.sort((a,b)=>(Number(a.receivedAt)||((Number(a.created_at)||0)*1000))-(Number(b.receivedAt)||((Number(b.created_at)||0)*1000))||String(a.id||a.messageId||"").localeCompare(String(b.id||b.messageId||"")) )
    galleryImages.clear()
    const html=[]
    let galleryId=0
    for(let i=0;i<messages.length;){
        const message=messages[i],id=message.id||message.messageId
        if(message.attachment&&!message.body&&isImageAttachment(message.attachment)){
            const group=[message]
            let j=i+1
            while(j<messages.length&&messages[j].attachment&&!messages[j].body&&isImageAttachment(messages[j].attachment)&&messages[j].is_mine===message.is_mine){group.push(messages[j]);j++}
            if(group.length>1){
                const key="gallery-"+(++galleryId),visible=group.slice(0,4)
                html.push('<article class="message image-message-group '+(message.is_mine?"mine":"")+'"><div class="image-grid" data-gallery-key="'+key+'">'+visible.map((item,index)=>'<button type="button" class="image-grid-item" data-gallery-key="'+key+'" data-gallery-index="'+index+'" aria-label="Open image '+(index+1)+'"><img src="'+(decryptedImageSources.get(String(item.id||item.messageId))||DEFAULT_IMAGE_SRC)+'" class="gallery-thumb" data-image-message="'+escapeHTML(item.id||item.messageId)+'" alt="'+escapeHTML(item.attachment.name||"Shared image")+'">'+(index===3&&group.length>4?'<span class="image-grid-more">+'+(group.length-4)+'</span>':"")+'</button>').join("")+'</div><time>'+new Date((group[group.length-1].created_at||Math.floor(Date.now()/1000))*1000).toLocaleString()+'</time></article>')
                const galleryItems=group.map(item=>({src:decryptedImageSources.get(String(item.id||item.messageId))||DEFAULT_IMAGE_SRC,alt:item.attachment.name||"Shared image",message:item}))
                galleryImages.set(key,galleryItems)
                i=j
                continue
            }
        }
        const attachment=message.attachment,imageAttachment=attachment&&isImageAttachment(attachment),name=attachment?.name||"File",fileMarkup=attachment?(imageAttachment?'<button type="button" class="single-image-button" data-gallery-key="single-'+escapeHTML(id)+'" data-gallery-index="0" aria-label="Open image"><img src="'+(decryptedImageSources.get(String(id))||DEFAULT_IMAGE_SRC)+'" class="message-image" data-image-message="'+escapeHTML(id)+'" alt="'+escapeHTML(name)+'"></button><span class="image-caption">'+escapeHTML(name)+'</span>':'<button type="button" class="message-file-card" data-file-message="'+escapeHTML(id)+'"><span class="message-file-icon"><i class="fas '+fileIcon(attachment.type)+'"></i></span><span class="message-file-details"><strong>'+escapeHTML(name)+'</strong><small>'+(Number(attachment.size)>0?Math.ceil(attachment.size/1024)+" KB":"File")+'</small></span><span class="message-file-action">'+(isPreviewableAttachment(attachment)?"Preview":"Download")+'</span></button>'):""
        const article='<article class="message '+(message.is_mine?"mine":"")+'">'+(message.body?'<div class="message-text">'+escapeHTML(message.body)+'</div>':"")+fileMarkup+'<time>'+new Date((message.created_at||Math.floor(Date.now()/1000))*1000).toLocaleString()+'</time></article>'
        html.push(article)
        if(imageAttachment)galleryImages.set("single-"+id,[{src:decryptedImageSources.get(String(id))||DEFAULT_IMAGE_SRC,alt:name,message}])
        i++
    }
    el.innerHTML=html.join("")+[...new Set(pendingUploads.filter(task=>task.conversationId===activeConversation).map(task=>task.batchId))].map(batchId=>renderUploadBubble(pendingUploads.filter(task=>task.batchId===batchId))).join("")+(typingVisible?'<div class="message typing-bubble" aria-label="Typing"><i></i><i></i><i></i></div>':"")
    observeVisibleImages()
    el.scrollTop=el.scrollHeight
}
async function refreshSafetyNumber(){
    identityTrusted=false
    if(!activeRecipientProtocolId||!activeConversation)return
    try{
        const {identity}=await api("/api/e2ee/identity/"+encodeURIComponent(activeRecipientProtocolId))
        if(!identity||identity.version!==1||typeof identity.x25519PublicKey!=="string"||typeof identity.ed25519PublicKey!=="string")throw new Error("Recipient encryption identity unavailable.")
        const canonical=JSON.stringify({version:identity.version,x25519PublicKey:identity.x25519PublicKey,ed25519PublicKey:identity.ed25519PublicKey})
        const digest=await crypto.subtle.digest("SHA-256",encoder.encode(canonical))
        const remoteFingerprint=[...new Uint8Array(digest)].map(value=>value.toString(16).padStart(2,"0")).join("")
        const trustKey="trusted-identity:"+activeRecipientProtocolId
        const trustedFingerprint=await vaultGet("device",trustKey)
        if(trustedFingerprint&&trustedFingerprint!==remoteFingerprint)return
        if(!trustedFingerprint)await vaultPut("device",trustKey,remoteFingerprint)
        identityTrusted=true
    }catch(error){logError("identity-check",error,{recipientProtocolId:activeRecipientProtocolId,conversationId:activeConversation})}
}
async function openConversation(id,recipient,protocolId){
    if(terminalMode)setTerminalMode(false);stopTyping();stopTerminalDraft();clearTerminal();clearTimeout(typingIndicatorTimer);if(activeConversation&&socket)socket.emit("conversation:leave",activeConversation)
    activeConversation=id;activeRecipient=recipient;activeRecipientProtocolId=protocolId||null;identityTrusted=false;typingVisible=false;activeAesKey=null;historyRequestId++;historyLoading=false;historyHasMore=true;legacyCursor=null;localCursor=null;legacyHasMore=false;historyConversation=id
    $("#messageInput").disabled=false;$("#messageForm button[type=submit]").disabled=false;messages=[];$("#chatWelcome").hidden=true;$("#activeChat").hidden=false;$("#chatRecipient").textContent=recipient;$("#messages").innerHTML='<div class="history-loader" hidden>Loading older messages…</div><div class="empty">Loading messages…</div>'
    await loadConversations();if(socket?.connected)socket.emit("conversation:join",id);await refreshSafetyNumber()
    if(device){try{activeAesKey=await getConversationKey(id,recipient)}catch(error){console.error("[UChat] Legacy key unavailable:",error.message)}}
    await loadOlderMessages(true)
    await api("/api/conversations/"+id+"/read",{method:"POST",body:"{}"}).catch(()=>{})
    loadConversations().catch(()=>{})
}
async function loadOlderMessages(initial=false){
    const el=$("#messages");if(!el||historyLoading||!historyHasMore||!activeConversation)return
    const conversationId=activeConversation,requestId=historyRequestId,oldHeight=el.scrollHeight,oldTop=el.scrollTop
    historyLoading=true
    let loader=el.querySelector(".history-loader");if(!loader){loader=document.createElement("div");loader.className="history-loader";el.prepend(loader)}loader.hidden=false;loader.textContent=initial?"Loading messages…":"Loading older messages…"
    try{
        const jobs=[]
        if(device){const query=new URLSearchParams({limit:"30"});if(legacyCursor){query.set("before",String(legacyCursor.created_at));query.set("beforeId",legacyCursor.id)}jobs.push(api("/api/conversations/"+conversationId+"/messages?"+query).then(async data=>{const page=data.messages;legacyCursor=page.length?{created_at:page[0].created_at,id:page[0].id}:legacyCursor;legacyHasMore=!!data.hasMore;return Promise.all(page.map(async message=>({...message,body:await decryptMessage(message)})))}))}
        jobs.push(window.UChatE2EE.loadAppMessages(conversationId,localCursor,30))
        const results=await Promise.all(jobs)
        if(conversationId!==activeConversation||requestId!==historyRequestId)return
        const legacy=device?results[0]:[],local=device?results[1]:results[0]
        for(const item of [...legacy,...local.messages])if(!messages.some(message=>(message.id||message.messageId)===(item.id||item.messageId)))messages.push({...item,id:item.id||item.messageId})
        if(local.nextCursor)localCursor=local.nextCursor
        historyHasMore=!!(legacyHasMore||local.hasMore)
        renderMessages()
        if(initial)el.scrollTop=el.scrollHeight
        else el.scrollTop=el.scrollHeight-oldHeight+oldTop
    }catch(error){if(conversationId===activeConversation&&requestId===historyRequestId){logError("history-load",error,{conversationId});if(initial)el.innerHTML='<div class="empty">Could not load messages. Reopen this conversation to retry.</div>'}}
    finally{if(requestId===historyRequestId){historyLoading=false;const current=$("#messages .history-loader");if(current)current.hidden=true}}
}

let homeLiveEntries=new Map(),homeLeaveTimers=new Map()
function ensureHomeActivity(){if(!document.body.classList.contains("home-page"))return null;let stack=$("#homeActivityStack");if(!stack){stack=document.createElement("section");stack.id="homeActivityStack";stack.className="home-activity-stack";stack.setAttribute("aria-label","New messages and live chats");const main=document.querySelector("main.layout");if(main)main.before(stack)}return stack}
function renderHomeActivity(){const stack=ensureHomeActivity();if(!stack)return;const rows=[];for(const [id,item] of homeLiveEntries)rows.push({kind:item.active?"live":"left",id,...item});for(const item of window.homeUnreadConversations||[])rows.push({kind:"message",id:item.id,name:item.recipient_public_name,count:item.unread_count,at:Number(item.last_message_at)||0});rows.sort((x,y)=>(y.at||0)-(x.at||0));const visible=rows.slice(0,6);stack.hidden=!visible.length;stack.innerHTML=visible.map(item=>item.kind==="message"?'<button type="button" class="home-activity-item message-arrival" data-open-conversation="'+escapeHTML(item.id)+'"><span class="home-activity-icon"><i class="fas fa-comment-dots"></i></span><span class="home-activity-copy"><strong>'+escapeHTML(item.name)+'</strong><small>'+item.count+' new message'+(item.count===1?"":"s")+'</small></span><i class="fas fa-chevron-right home-activity-arrow"></i></button>':item.kind==="live"?'<button type="button" class="home-activity-item live-arrival" data-open-conversation="'+escapeHTML(item.id)+'" data-open-live="1"><span class="home-activity-icon live-pulse"><i class="fas fa-signal"></i></span><span class="home-activity-copy"><strong>'+escapeHTML(item.name)+' wants to live chat</strong><small>Tap to join the live terminal</small></span><i class="fas fa-chevron-right home-activity-arrow"></i></button>':'<div class="home-activity-item live-left"><span class="home-activity-icon"><i class="fas fa-signal"></i></span><span class="home-activity-copy"><small>@'+escapeHTML(item.name)+' left live mode</small></span></div>').join("")}
async function refreshHomeMessageStack(){if(!document.body.classList.contains("home-page")||!currentUser)return;const data=await api("/api/conversations");window.homeUnreadConversations=data.conversations.filter(item=>Number(item.unread_count)>0);renderHomeActivity()}
function showHomeLivePresence(data){if(!document.body.classList.contains("home-page")||!data?.conversationId||!data.publicName)return;const id=String(data.conversationId);clearTimeout(homeLeaveTimers.get(id));homeLiveEntries.set(id,{name:data.publicName,active:!!data.active,at:Date.now()});if(!data.active)homeLeaveTimers.set(id,setTimeout(()=>{homeLiveEntries.delete(id);homeLeaveTimers.delete(id);renderHomeActivity()},9000));renderHomeActivity()}
document.addEventListener("click",event=>{const item=event.target.closest("[data-open-conversation]");if(!item)return;const query=new URLSearchParams({conversation:item.dataset.openConversation});if(item.dataset.openLive==="1")query.set("live","1");location.href="/chat?"+query.toString()});
async function receiveMessage(message){loadConversations().catch(()=>{});if(document.body.classList.contains("home-page")&&!message.is_mine)refreshHomeMessageStack().catch(()=>{});if(message.conversation_id!==activeConversation)return;const body=await decryptMessage(message);if(!messages.some(item=>item.id===message.id)){messages.push({...message,body});scheduleMessagesRender()}}function ensureActivityUI(){
    let button=$("#notificationButton"),panel=$("#notificationPanel")
    if(!button){
        const actions=$(".top-actions")
        if(actions){button=document.createElement("button");button.id="notificationButton";button.className="button quiet";button.type="button";button.innerHTML='<i class="far fa-bell"></i> Activity <span id="notificationCount" class="count-badge" hidden>0</span>';actions.insertBefore(button,$("#logout"));panel=document.createElement("section");panel.id="notificationPanel";panel.className="notification-panel";panel.hidden=true;actions.appendChild(panel)}
    }
    if(button&&!button.dataset.bound){button.dataset.bound="1";button.addEventListener("click",async()=>{panel.hidden=!panel.hidden;button.setAttribute("aria-expanded",String(!panel.hidden));if(!panel.hidden){await loadNotifications();await api("/api/notifications/read",{method:"POST",body:"{}"});updateNotificationCount(0)}})}
    const close=$("#closeActivity");if(close&&!close.dataset.bound){close.dataset.bound="1";close.addEventListener("click",()=>{if(panel)panel.hidden=true;button?.setAttribute("aria-expanded","false")})}
    if(!document.querySelector("#wallArrivals")){const arrivals=document.createElement("div");arrivals.id="wallArrivals";arrivals.className="wall-arrivals";arrivals.hidden=true;document.body.appendChild(arrivals)}
    if(!document.documentElement.dataset.activityOutside){document.documentElement.dataset.activityOutside="1";document.addEventListener("click",event=>{if(!event.target.closest(".activity-wrap")){if(panel)panel.hidden=true;button?.setAttribute("aria-expanded","false")}if(!event.target.closest(".profile-wrap")){const menu=$("#profileMenu"),trigger=$("#profileMenuButton");if(menu)menu.hidden=true;trigger?.setAttribute("aria-expanded","false")}})}
}
function updateNotificationCount(count){const badge=$("#notificationCount");if(!badge)return;badge.hidden=!count;badge.textContent=count>99?"99+":String(count)}
async function loadBlockedUsers(){const list=$("#blockedUsersList");if(!list)return;list.innerHTML='<div class="empty">Loading blocked users…</div>';try{const data=await api("/api/blocks");list.innerHTML=data.users.length?data.users.map(user=>'<div class="blocked-user-row"><span>'+escapeHTML(user.public_name)+'</span><button type="button" class="button quiet" data-unblock="'+escapeHTML(user.public_name)+'">Unblock</button></div>').join(""):'<div class="empty">You have not blocked anyone.</div>'}catch(error){list.innerHTML='<div class="empty">Could not load blocked users.</div>';console.error("[UChat] Block list unavailable:",error.message)}}
async function loadNotifications(){if(!currentUser)return;ensureActivityUI();try{const data=await api("/api/notifications");updateNotificationCount(data.unread||0);const items=$("#notificationItems")||$("#notificationPanel");if(items)items.innerHTML=data.notifications.length?data.notifications.map(item=>'<article class="notification-item"><span class="notification-icon"><i class="fas fa-reply"></i></span><div><strong>'+escapeHTML(item.type==="post_reply"?"New reply to your post":"New activity")+'</strong><p>'+escapeHTML((item.payload?.from||"Someone")+" replied: "+(item.payload?.preview||""))+'</p><small>'+timeAgo(item.created_at)+'</small></div></article>').join(""):'<div class="activity-empty"><i class="far fa-bell-slash"></i><strong>You are all caught up</strong><span>New replies will show up here.</span></div>'}catch(error){console.error("[UChat] Notifications unavailable:",error.message)}}
function showWallArrival(post){if(!currentUser||!location.pathname.startsWith("/chat"))return;ensureActivityUI();const panel=$("#wallArrivals");const arrivals=JSON.parse(panel.dataset.arrivals||"[]");arrivals.unshift(post);panel.dataset.arrivals=JSON.stringify(arrivals);panel.innerHTML=arrivals.slice(0,5).map(item=>'<div class="wall-arrival"><strong>'+escapeHTML(item.public_name)+'</strong><p>'+escapeHTML(item.body)+'</p></div>').join("")+(arrivals.length>5?'<div class="wall-arrival-more">and '+(arrivals.length-5)+' more posts arrived</div>':"")+'<button class="post-delete" data-dismiss-arrivals>Dismiss</button>';panel.hidden=false}
function startTyping(){if(terminalMode){sendTerminalDraft();return}if(!activeConversation||!socket?.connected)return;if(!typingActive){typingActive=true;socket.emit("typing:start",activeConversation)}clearTimeout(typingTimer);typingTimer=setTimeout(stopTyping,1300)}
function stopTyping(){clearTimeout(typingTimer);typingTimer=null;if(typingActive&&socket?.connected&&activeConversation)socket.emit("typing:stop",activeConversation);typingActive=false}
function connectSocket(){if(socket)socket.disconnect();if(!window.io)return;socket=io();socket.on("message:new",receiveMessage);socket.on("terminal:presence",data=>{showHomeLivePresence(data);if(data.conversationId===activeConversation&&data.senderId!==currentUser?.protocolId&&!data.active){terminalLines.push({id:crypto.randomUUID(),system:true,text:"@"+(data.publicName||activeRecipient)+" left live mode"});renderTerminalLines()}});socket.on("terminal:hello",data=>{if(data.conversationId===activeConversation&&data.publicName!==currentUser?.publicName)receiveTerminalHello(data).catch(error=>logError("terminal-key-exchange",error))});socket.on("terminal:commit",data=>{if(data.conversationId!==activeConversation)return;const line=terminalLines.find(item=>item.id===data.lineId);if(line){line.active=false;line.committed=true;terminalLines=terminalLines.filter(item=>item.id!==data.lineId);terminalLines.push(line);renderTerminalLines()}});socket.on("terminal:clear",data=>{if(data.conversationId===activeConversation)clearTerminal(false)});socket.on("terminal:line",async data=>{if(!terminalMode||data.conversationId!==activeConversation||data.publicName===currentUser?.publicName)return;let line=terminalLines.find(item=>item.id===data.lineId);if(!line){line={id:data.lineId,mine:false,name:data.publicName||activeRecipient,text:"",active:true,revision:0};terminalLines.push(line)}if(data.active===false){line.active=false;renderTerminalLines();return}if(!terminalSharedKey||!Number.isSafeInteger(data.revision)||data.revision<=(line.revision||0))return;try{const clear=await crypto.subtle.decrypt({name:"AES-GCM",iv:unb64(data.iv)},terminalSharedKey,unb64(data.ciphertext));if(data.revision<=(line.revision||0))return;line.revision=data.revision;line.text=decoder.decode(clear).slice(0,4000);line.active=!line.committed;terminalLines=terminalLines.filter(item=>item.id!==line.id);terminalLines.push(line);renderTerminalLines()}catch(error){logError("terminal-decrypt",error,{conversationId:activeConversation})}});socket.on("typing",data=>{if(terminalMode||data.conversationId!==activeConversation)return;clearTimeout(typingIndicatorTimer);typingVisible=!!data.typing;if(typingVisible)typingIndicatorTimer=setTimeout(()=>{typingVisible=false;renderTypingIndicator()},2500);renderTypingIndicator()});socket.on("connect",()=>{void ("[UChat][Socket] Connected",{socketId:socket.id});if(activeConversation)socket.emit("conversation:join",activeConversation,()=>{if(terminalMode){socket.emit("terminal:presence",{conversationId:activeConversation,active:true});startTerminalKeys().catch(error=>logError("terminal-reconnect",error))}})});socket.on("connect_error",error=>logError("socket-connect",error,{connected:socket.connected}));socket.on("disconnect",reason=>{terminalLines=terminalLines.filter(line=>line.mine);terminalLines.forEach(line=>line.active=false);renderTerminalLines();typingActive=false;typingVisible=false;clearTimeout(typingTimer);clearTimeout(typingIndicatorTimer);console.error("[UChat][Socket] Disconnected",reason);renderTypingIndicator()});socket.on("reconnect_attempt",attempt=>void ("[UChat][Socket] Reconnect attempt",attempt));socket.on("wall:post",post=>{loadPosts();showWallArrival(post)});socket.on("wall:delete",loadPosts);socket.on("wall:reply",data=>{const box=$("#post-replies-"+data.postId);if(box&&!box.hidden)refreshPostReplies(data.postId).catch(()=>{})});socket.on("notification:new",()=>loadNotifications());socket.on("user:blocked",()=>{if(activeConversation)toast("This conversation is no longer available.");loadConversations().catch(()=>{})})}
$("#openBlockedUsers")?.addEventListener("click",async()=>{const dialog=$("#blockedUsersDialog");dialog?.showModal();await loadBlockedUsers()})
$("#openAuth").addEventListener("click",()=>{setMode("login");dialog.showModal()})
$("#profileUsernameForm")?.addEventListener("submit",async event=>{event.preventDefault();const input=$("#profileUsername"),button=event.submitter||event.currentTarget.querySelector("button");button.disabled=true;try{const data=await api("/api/profile/username",{method:"PUT",body:JSON.stringify({publicName:input.value.trim()})});currentUser.publicName=data.publicName;setUser(currentUser);await loadPosts();if($("#conversationList"))await loadConversations();toast("Public username updated.")}catch(error){toast(error.message)}finally{button.disabled=false}})
$("#copyPublicIdBtn")?.addEventListener("click",async()=>{if(!currentUser)return;try{await navigator.clipboard.writeText("@"+currentUser.publicName);toast("Username copied.")}catch{toast("Could not copy username.")}})
if(new URLSearchParams(location.search).get("login")==="1"){setMode("login");dialog.showModal()}
$("#closeAuth").addEventListener("click",()=>dialog.close())
$("#switchAuth").addEventListener("click",()=>setMode(mode==="login"?"register":"login"))
authForm.addEventListener("submit",async event=>{event.preventDefault();$("#authError").textContent="";const button=$("#authSubmit");button.disabled=true;try{const payload={username:$("#username").value.trim(),password:$("#password").value};if(mode==="register")payload.publicName=$("#publicUsername").value.trim();const data=await api(mode==="login"?"/api/login":"/api/register",{method:"POST",body:JSON.stringify(payload)});setUser(data.user);dialog.close();authForm.reset();setMode("login");await loadPosts();try{await setupDevice()}catch(error){console.error("[UChat] Legacy key unavailable:",error.message)}connectSocket();if(document.body.classList.contains("chat-page")){try{await setupSignal()}catch(error){toast("Encrypted messaging could not start: "+error.message)}}await loadNotifications();toast("Welcome to UChat.")}catch(error){$("#authError").textContent=error.message}finally{button.disabled=false}})
$("#logout").addEventListener("click",async()=>{try{await api("/api/logout",{method:"POST",body:"{}"});if(socket)socket.disconnect();await signalClose?.();signalClose=null;signalClient=null;signalRelay=null;setUser(null);activeConversation=null;activeRecipientProtocolId=null;activeAesKey=null;await loadPosts();toast("Signed out.")}catch(error){toast(error.message)}})
postForm.addEventListener("submit",async event=>{event.preventDefault();const body=$("#postBody").value.trim();if(!body)return;const button=postForm.querySelector("button");button.disabled=true;try{await api("/api/posts",{method:"POST",body:JSON.stringify({body})});$("#postBody").value="";await loadPosts();toast("Your post is live for 24 hours.")}catch(error){toast(error.message)}finally{button.disabled=false}})
postsEl.addEventListener("click",async event=>{const button=event.target.closest("button");if(!button)return;if(button.dataset.delete){try{await api("/api/posts/"+button.dataset.delete,{method:"DELETE"});await loadPosts();toast("Post deleted.")}catch(error){toast(error.message)}}else if(button.dataset.replies){await togglePostReplies(button.dataset.replies)}else if(button.dataset.privateReply){privatePostReply(button.dataset.privateReply,button.dataset.postId)}})
postsEl.addEventListener("submit",async event=>{const form=event.target.closest("[data-reply-form]");if(!form)return;event.preventDefault();const body=form.elements.body.value.trim();if(!body)return;try{await api("/api/posts/"+form.dataset.replyForm+"/replies",{method:"POST",body:JSON.stringify({body})});form.reset();await refreshPostReplies(form.dataset.replyForm);toast("Reply published.")}catch(error){toast(error.message)}})
document.addEventListener("click",async event=>{const menuTrigger=event.target.closest("[data-chat-menu]");if(menuTrigger){const row=menuTrigger.closest(".conversation-row"),menu=row?.querySelector(".conversation-context-menu"),wasOpen=menu&&!menu.hidden;document.querySelectorAll(".conversation-context-menu").forEach(item=>item.hidden=true);document.querySelectorAll("[data-chat-menu]").forEach(item=>item.setAttribute("aria-expanded","false"));if(menu){menu.hidden=wasOpen;menuTrigger.setAttribute("aria-expanded",String(!wasOpen))}return}if(!event.target.closest(".conversation-options"))document.querySelectorAll(".conversation-context-menu").forEach(item=>{item.hidden=true;item.closest(".conversation-options")?.querySelector("[data-chat-menu]")?.setAttribute("aria-expanded","false")});const del=event.target.closest("[data-delete-conversation]");if(del){event.stopPropagation();if(!confirm("Delete this conversation and clear your history? The other participant keeps their copy."))return;try{const result=await api("/api/conversations/"+del.dataset.deleteConversation,{method:"DELETE",body:"{}"});await clearLocalConversationMessages(del.dataset.deleteConversation,result.clearedAt);if(activeConversation===del.dataset.deleteConversation){activeConversation=null;$("#activeChat").hidden=true;$("#chatWelcome").hidden=false}await loadConversations()}catch(error){toast(error.message)}return}if(event.target.closest("[data-dismiss-arrivals]")){$("#wallArrivals").hidden=true;$("#wallArrivals").dataset.arrivals="[]"}const unblock=event.target.closest("[data-unblock]");if(unblock){try{await api("/api/users/"+encodeURIComponent(unblock.dataset.unblock)+"/block",{method:"DELETE",body:"{}"});await loadBlockedUsers();await loadNotifications();toast("User unblocked.")}catch(error){toast(error.message)}}const block=event.target.closest("[data-block-conversation]");if(block){const recipient=block.dataset.recipient;if(!confirm("Block "+recipient+"? They will no longer be able to message you."))return;try{await api("/api/users/"+encodeURIComponent(recipient)+"/block",{method:"POST",body:"{}"});if(activeConversation===block.dataset.blockConversation){activeConversation=null;$("#activeChat").hidden=true;$("#chatWelcome").hidden=false}toast("User blocked.");await loadConversations();return}catch(error){toast(error.message)}}})

$("#userSearch")?.addEventListener("submit",async event=>{event.preventDefault();const query=$("#searchUser").value.trim().replace(/^@/,"");if(query.length<3)return;try{await findUsers(query)}catch(error){toast(error.message)}})
$("#searchResults")?.addEventListener("click",async event=>{const button=event.target.closest("[data-user]");if(!button)return;try{await createConversation(button.dataset.user);$("#searchResults").innerHTML="";$("#searchUser").value=""}catch(error){toast(error.message)}})
$("#conversationList")?.addEventListener("contextmenu",event=>{const item=event.target.closest("[data-conversation]");if(!item)return;event.preventDefault();const row=item.closest(".conversation-row"),trigger=row?.querySelector("[data-chat-menu]");trigger?.click()});
document.addEventListener("keydown",event=>{if(event.key==="Escape")document.querySelectorAll(".conversation-context-menu").forEach(menu=>{menu.hidden=true;menu.closest(".conversation-options")?.querySelector("[data-chat-menu]")?.setAttribute("aria-expanded","false")})});
$("#conversationList")?.addEventListener("click",async event=>{const button=event.target.closest("[data-conversation]");if(!button)return;const item=button.querySelector("strong").textContent;try{await openConversation(button.dataset.conversation,item,button.dataset.protocol)}catch(error){toast(error.message)}})
const fullImageSources=new Map(),fullImageJobs=new Map();
async function loadGalleryOriginal(item){const message=item?.message,id=String(message?.id||message?.messageId||"");if(!message?.attachment||!id)throw new Error("Image attachment unavailable.");if(fullImageSources.has(id)){item.src=fullImageSources.get(id);return}if(fullImageJobs.has(id)){item.src=await fullImageJobs.get(id);return}let timeout;const job=Promise.race([decryptAttachment(message.attachment,activeConversation),new Promise((_,reject)=>{timeout=setTimeout(()=>reject(new Error("Image loading timed out.")),30000)})]).then(blob=>{const src=URL.createObjectURL(blob);fullImageSources.set(id,src);return src}).finally(()=>{clearTimeout(timeout);fullImageJobs.delete(id)});fullImageJobs.set(id,job);item.src=await job}
function showGalleryImage(){const viewer=$("#imageViewer"),full=$("#imageViewerImage"),counter=$("#imageViewerCounter"),previous=$("#imageViewerPrevious"),next=$("#imageViewerNext"),item=activeGallery[activeGalleryIndex],status=$("#imageViewerUploadStatus"),action=$("#imageViewerUploadAction"),panel=status?.closest(".image-viewer-upload"),loading=$("#imageViewerLoading"),loadingText=$("#imageViewerLoadingText"),retry=$("#imageViewerRetry");if(!item||!viewer||!full)return;full.src=item.src;full.alt=item.alt||"Shared image";if(loading){loading.hidden=!!item.fullLoaded;loadingText.textContent="Loading full image";retry.hidden=true}if(item.message&&!item.fullLoaded&&!item.fullLoading){item.fullLoading=true;if(loading)loading.hidden=false;loadGalleryOriginal(item).then(()=>{item.fullLoaded=true;if(activeGallery[activeGalleryIndex]===item&&viewer.open)full.src=item.src}).catch(error=>{logError("image-original",error,{messageId:item.message.id||item.message.messageId});if(activeGallery[activeGalleryIndex]===item&&viewer.open){if(loadingText)loadingText.textContent="Could not load full image";if(retry)retry.hidden=false}}).finally(()=>{item.fullLoading=false;if(activeGallery[activeGalleryIndex]===item&&loading&&item.fullLoaded)loading.hidden=true})}else if(item.fullLoading&&loading){loading.hidden=false;if(loadingText)loadingText.textContent="Loading full image"}counter.textContent=(activeGalleryIndex+1)+" / "+activeGallery.length;previous.hidden=activeGallery.length<2;next.hidden=activeGallery.length<2;if(item.pendingTask){if(panel)panel.hidden=false;const task=item.pendingTask,progress=Math.round(task.progress||0),retryUpload=task.status==="failed"||task.status==="cancelled",locked=task.status==="saving"||task.status==="sending"||task.status==="cancelling";status.hidden=false;status.textContent=task.status==="saving"?"Saving":task.status==="sending"?"Sending":task.status==="cancelling"?"Cancelling":retryUpload?(task.status==="failed"?"Failed":"Cancelled"):task.status==="sent"?"Sent":progress+"%";const ring=$("#imageViewerUploadRing");if(ring)ring.setAttribute("stroke-dashoffset",String(113.1-(113.1*progress/100)));action.hidden=task.status==="sent";action.disabled=locked;action.dataset.uploadAction=retryUpload?"retry":"cancel";action.dataset.uploadId=task.id;action.innerHTML='<i class="fas '+(retryUpload?"fa-rotate-right":"fa-xmark")+'"></i>'}else{if(panel)panel.hidden=true;status.hidden=true;action.hidden=true}if(!viewer.open)viewer.showModal()}

function moveGallery(direction){if(!activeGallery.length)return;activeGalleryIndex=(activeGalleryIndex+direction+activeGallery.length)%activeGallery.length;showGalleryImage()}
$("#messages")?.addEventListener("scroll",()=>{const el=$("#messages");if(el&&el.scrollTop<=70)loadOlderMessages().catch(error=>logError("history-scroll",error,{conversationId:activeConversation}))},{passive:true})
$("#messages")?.addEventListener("click",event=>{const fileTrigger=event.target.closest("[data-file-message]");if(fileTrigger){const message=messages.find(item=>(item.id||item.messageId)===fileTrigger.dataset.fileMessage);if(message?.attachment)openAttachment(message.attachment,activeConversation).catch(error=>{logError("file-open",error,{messageId:fileTrigger.dataset.fileMessage});toast("Could not open this file: "+error.message)});return}const trigger=event.target.closest("[data-gallery-key]");if(!trigger)return;const gallery=galleryImages.get(trigger.dataset.galleryKey);if(!gallery?.length)return;activeGallery=gallery;activeGalleryIndex=Math.min(Number(trigger.dataset.galleryIndex)||0,gallery.length-1);showGalleryImage()})
$("#imageViewer")?.addEventListener("click",event=>{if(event.target.closest("#imageViewerRetry")){const item=activeGallery[activeGalleryIndex];if(item){item.fullLoaded=false;item.fullLoading=false;const id=String(item.message?.id||item.message?.messageId||"");fullImageJobs.delete(id);showGalleryImage()}return}if(event.target.closest("#imageViewerUploadAction")){const button=event.target.closest("#imageViewerUploadAction"),task=pendingUploads.find(item=>item.id===button.dataset.uploadId);if(task){if(button.dataset.uploadAction==="cancel")cancelPendingUpload(task.id);else{task.cancelled=false;task.status="queued";task.progress=0;task.error=null;uploadQueue.push(task);runUploadQueue()}showGalleryImage()}return}if(event.target===event.currentTarget||event.target.closest("[data-close-image-viewer]"))event.currentTarget.close();else if(event.target.closest("#imageViewerPrevious"))moveGallery(-1);else if(event.target.closest("#imageViewerNext"))moveGallery(1)})
$("#imageViewer")?.addEventListener("keydown",event=>{if(event.key==="ArrowLeft"){event.preventDefault();moveGallery(-1)}else if(event.key==="ArrowRight"){event.preventDefault();moveGallery(1)}})
function renderSelectedFiles(){
    const list=$("#imagePreviewList")
    if(!list)return
    list.innerHTML=selectedFiles.map((item,index)=>'<div class="image-preview-item">'+(item.url?'<img src="'+escapeHTML(item.url)+'" alt="">':'<span class="message-file-icon"><i class="fas '+fileIcon(fileMime(item.file))+'"></i></span>')+'<div><strong>'+escapeHTML(item.file.name)+'</strong><span>'+Math.ceil(item.file.size/1024)+' KB</span></div><button type="button" data-remove-selected-image="'+index+'" aria-label="Remove file"><i class="fas fa-times"></i></button></div>').join("")
    $("#imagePreview").hidden=!selectedFiles.length
}
const attachmentMenu=$("#attachmentMenu"),attachmentButton=$("#attachImage"),attachmentInput=$("#imageInput");
attachmentButton?.addEventListener("click",()=>{if(!attachmentMenu)return;attachmentMenu.hidden=!attachmentMenu.hidden;attachmentButton.setAttribute("aria-expanded",String(!attachmentMenu.hidden))});
document.addEventListener("click",event=>{if(!event.target.closest(".attachment-picker")){if(attachmentMenu)attachmentMenu.hidden=true;attachmentButton?.setAttribute("aria-expanded","false")}const choice=event.target.closest("[data-attach-kind]");if(!choice)return;const accepts={pictures:"image/*",documents:".pdf,.doc,.docx,.odt,.rtf,.txt,.csv,.xls,.xlsx,.ppt,.pptx,.json,.xml",audio:"audio/*",videos:"video/*",files:""};if(attachmentInput){attachmentInput.accept=accepts[choice.dataset.attachKind]||"*/*";attachmentInput.click()}if(attachmentMenu)attachmentMenu.hidden=true;attachmentButton?.setAttribute("aria-expanded","false")});
attachmentInput?.addEventListener("change",()=>{
    const files=[...($("#imageInput").files||[])];$("#imageInput").value=""
    for(const file of files){if(file.size>20*1024*1024){toast(file.name+" exceeds 20 MB.");continue}if(isImageAttachment({type:fileMime(file)}))cropQueue.push(file);else selectedFiles.push({file,url:null})}
    renderSelectedFiles();processCropQueue()
})
const cropDialog=$("#imageCropDialog"),cropImage=$("#imageCropImage"),cropStage=$("#imageCropStage"),cropSelection=$("#imageCropSelection"),cropStrip=$("#imageCropStrip"),cropLoading=$("#imageCropLoading")
function updateCropSelection(){if(!cropSelection||!cropRect)return;const bounds=cropImage.getBoundingClientRect(),stageBounds=cropStage.getBoundingClientRect();Object.assign(cropSelection.style,{left:bounds.left-stageBounds.left+cropRect.x+"px",top:bounds.top-stageBounds.top+cropRect.y+"px",width:cropRect.w+"px",height:cropRect.h+"px"})}
function selectCropImage(index){if(!cropActive?.items[index])return;cropActive.index=index;const item=cropActive.items[index];$("#imageCropName").textContent=item.file.name+(cropActive.cropped.has(index)?" • Cropped":"");cropStrip.querySelectorAll("[data-crop-index]").forEach(button=>button.classList.toggle("active",Number(button.dataset.cropIndex)===index));cropLoading.hidden=false;cropImage.onload=()=>{cropLoading.hidden=true;requestAnimationFrame(()=>{const bounds=cropImage.getBoundingClientRect();cropRect={x:0,y:0,w:bounds.width,h:bounds.height};updateCropSelection()})};cropImage.src=item.url}
async function processCropQueue(){if(cropActive||!cropQueue.length||!cropDialog)return;const files=cropQueue.splice(0),items=[];cropLoading.hidden=false;try{for(const file of files){try{const bitmap=await createImageBitmap(file,{imageOrientation:"from-image"});items.push({file,bitmap,url:URL.createObjectURL(file)})}catch(error){selectedFiles.push({file,url:URL.createObjectURL(file)})}}if(!items.length){cropLoading.hidden=true;renderSelectedFiles();return}cropActive={items,index:0,cropped:new Map()};cropStrip.innerHTML=items.map((item,index)=>'<button type="button" class="image-crop-thumb" data-crop-index="'+index+'" aria-label="Select '+escapeHTML(item.file.name)+'"><img src="'+escapeHTML(item.url)+'" alt=""><span>'+(index+1)+'</span></button>').join("");cropStrip.onclick=event=>{const button=event.target.closest("[data-crop-index]");if(button)selectCropImage(Number(button.dataset.cropIndex))};cropDialog.showModal();selectCropImage(0)}catch(error){for(const item of items){item.bitmap.close?.();URL.revokeObjectURL(item.url);selectedFiles.push({file:item.file,url:URL.createObjectURL(item.file)})}cropActive=null;cropLoading.hidden=true;renderSelectedFiles()}}
async function cropCurrentImage(){if(!cropActive)return;const {file,bitmap}=cropActive.items[cropActive.index],bounds=cropImage.getBoundingClientRect();if(!cropRect||!bounds.width||!bounds.height)return;const sx=Math.max(0,Math.round(cropRect.x*bitmap.width/bounds.width)),sy=Math.max(0,Math.round(cropRect.y*bitmap.height/bounds.height)),sw=Math.max(1,Math.min(bitmap.width-sx,Math.round(cropRect.w*bitmap.width/bounds.width))),sh=Math.max(1,Math.min(bitmap.height-sy,Math.round(cropRect.h*bitmap.height/bounds.height))),canvas=document.createElement("canvas"),outputType=["image/jpeg","image/png","image/webp"].includes(file.type)?file.type:"image/png",outputName=outputType===file.type?file.name:file.name.replace(/\.[^.]+$/,"")+".png";canvas.width=sw;canvas.height=sh;canvas.getContext("2d").drawImage(bitmap,sx,sy,sw,sh,0,0,sw,sh);const output=await new Promise(resolve=>canvas.toBlob(blob=>resolve(blob?new File([blob],outputName,{type:outputType,lastModified:file.lastModified}):file),outputType,outputType==="image/jpeg"?0.92:undefined));cropActive.cropped.set(cropActive.index,output);$("#imageCropName").textContent=file.name+" • Cropped";cropStrip.querySelectorAll("[data-crop-index]")[cropActive.index]?.classList.add("cropped")}
function finishCropBatch(){if(!cropActive)return;for(let i=0;i<cropActive.items.length;i++){const item=cropActive.items[i],file=cropActive.cropped.get(i)||item.file;selectedFiles.push({file,url:URL.createObjectURL(file)});item.bitmap.close?.();URL.revokeObjectURL(item.url)}cropActive=null;cropRect=null;cropStrip.innerHTML="";cropDialog.close();cropLoading.hidden=true;renderSelectedFiles();processCropQueue()}
cropStage?.addEventListener("pointerdown",event=>{if(!cropActive)return;const bounds=cropImage.getBoundingClientRect(),x=Math.max(0,Math.min(bounds.width,event.clientX-bounds.left)),y=Math.max(0,Math.min(bounds.height,event.clientY-bounds.top));cropDrag={x,y};cropRect={x,y,w:1,h:1};cropStage.setPointerCapture(event.pointerId);updateCropSelection()})
cropStage?.addEventListener("pointermove",event=>{if(!cropDrag)return;const bounds=cropImage.getBoundingClientRect(),x=Math.max(0,Math.min(bounds.width,event.clientX-bounds.left)),y=Math.max(0,Math.min(bounds.height,event.clientY-bounds.top));cropRect={x:Math.min(x,cropDrag.x),y:Math.min(y,cropDrag.y),w:Math.max(1,Math.abs(x-cropDrag.x)),h:Math.max(1,Math.abs(y-cropDrag.y))};updateCropSelection()})
cropStage?.addEventListener("pointerup",()=>{cropDrag=null})
cropStage?.addEventListener("pointercancel",()=>{cropDrag=null})
$("#imageCropApply")?.addEventListener("click",()=>cropCurrentImage().catch(error=>logError("image-crop",error)))
$("#imageCropOriginal")?.addEventListener("click",finishCropBatch)
$("#imageCropCancel")?.addEventListener("click",()=>{if(cropActive)for(const item of cropActive.items){item.bitmap.close?.();URL.revokeObjectURL(item.url)}cropActive=null;cropRect=null;cropStrip.innerHTML="";cropLoading.hidden=true;cropDialog.close();processCropQueue()})
$("#imagePreview")?.addEventListener("click",event=>{
    const remove=event.target.closest("[data-remove-selected-image]")
    if(!remove)return
    const index=Number(remove.dataset.removeSelectedImage),item=selectedFiles[index]
    if(item?.url)URL.revokeObjectURL(item.url)
    selectedFiles.splice(index,1)
    renderSelectedFiles()
})
function cancelPendingUpload(id){
    const task=pendingUploads.find(item=>item.id===id)
    if(!task||task.status==="sent"||task.status==="saving"||task.status==="cancelling")return
    task.cancelled=true
    if(activeUpload===task){const wasUploading=task.status==="uploading"||task.status==="sending";task.status="cancelling";if(wasUploading)window.UChatE2EE?.cancelCurrentUpload?.()}
    else{task.status="cancelled";uploadQueue=uploadQueue.filter(item=>item!==task)}
    updateUploadBubble(task)
}
async function uploadFileTask(task){
    if(task.cancelled)return
    activeUpload=task;task.status="preparing";task.progress=0;renderMessages()
    try{
        let attachment=task.attachment
        if(!attachment){
            const original=await encryptAttachment(task.file)
            if(task.cancelled)return
            let thumbnail=null
            if(imageTypes.has(original.metadata.type)){
                const thumbFile=await createImageThumbnail(task.file)
                if(thumbFile)thumbnail=await encryptAttachment(thumbFile)
            }
            if(task.cancelled)return
            task.status="uploading";renderMessages()
            const totalBytes=original.bytes.length+(thumbnail?.bytes.length||0);let uploadedBytes=0
            const uploadPart=async part=>{
                const result=await signalRelay.uploadEncryptedFile(task.conversationId,part.bytes)
                if(!result?.fileId||!result?.sha256)throw new Error("The server did not confirm the encrypted file.")
                uploadedBytes+=part.bytes.length
                return {...part.metadata,fileId:result.fileId,sha256:result.sha256}
            }
            let thumbnailMetadata=null
            if(thumbnail){
                window.UChatE2EE?.setUploadProgressListener?.((loaded,total)=>{if(activeUpload===task&&!task.cancelled){task.progress=totalBytes?(loaded/Math.max(1,total)*thumbnail.bytes.length)/totalBytes*100:0;updateUploadBubble(task)}})
                thumbnailMetadata=await uploadPart(thumbnail)
            }
            window.UChatE2EE?.setUploadProgressListener?.((loaded,total)=>{if(activeUpload===task&&!task.cancelled){task.progress=totalBytes?(uploadedBytes+(total?loaded/total*original.bytes.length:0))/totalBytes*100:0;updateUploadBubble(task)}})
            const originalMetadata=await uploadPart(original)
            attachment={...originalMetadata,...(thumbnailMetadata?{thumbnail:thumbnailMetadata}:{})}
            task.attachment=attachment
        }
        window.UChatE2EE?.setUploadProgressListener?.(null)
        if(task.cancelled)return
        task.progress=100;task.status="sending";updateUploadBubble(task)
        const payload={body:task.body||"",conversationId:task.conversationId,attachment,sentAt:Date.now()}
        const result=await signalClient.send(task.recipientProtocolId,payload)
        if(task.cancelled)return
        task.status="saving";updateUploadBubble(task)
        try{
            const saved=await window.UChatE2EE.saveAppMessage({messageId:result.messageId,conversationId:task.conversationId,senderId:currentUser.protocolId,content:payload,receivedAt:payload.sentAt,is_mine:true})
            if(activeConversation===task.conversationId&&!messages.some(item=>item.id===saved.messageId))messages.push({...saved,id:saved.messageId})
        }catch(error){logError("upload-local-save",error,{messageId:result.messageId});toast("File sent, but local history could not be saved.")}
        task.status="sent"
        for(const item of activeGallery)if(item.pendingTask===task)delete item.pendingTask
        if(activeGallery.length&&$("#imageViewer")?.open)showGalleryImage()
        const batchItems=pendingUploads.filter(item=>item.batchId===task.batchId)
        if(batchItems.every(item=>item.status==="sent")){for(const item of batchItems)if(item.previewUrl)URL.revokeObjectURL(item.previewUrl);pendingUploads=pendingUploads.filter(item=>item.batchId!==task.batchId)}
        if(activeConversation===task.conversationId)renderMessages()
        loadConversations().catch(()=>{})
    }catch(error){
        window.UChatE2EE?.setUploadProgressListener?.(null)
        task.status=task.cancelled||/cancel/i.test(error.message)?"cancelled":"failed"
        task.error=error.message
        logError("file-upload",error,{file:task.file.name,conversationId:task.conversationId})
        updateUploadBubble(task)
    }finally{if(activeUpload===task){activeUpload=null;if(task.cancelled&&task.status==="cancelling"){task.status="cancelled";updateUploadBubble(task)}}}
}
async function runUploadQueue(){
    if(uploadQueueRunning)return
    uploadQueueRunning=true
    while(uploadQueue.length){
        const task=uploadQueue.shift()
        if(task.cancelled)continue
        await uploadFileTask(task)
    }
    uploadQueueRunning=false
}
function queueFileUploads(files,body){
    const batchId=crypto.randomUUID(),batch=files.map((item,index)=>({id:crypto.randomUUID(),batchId,file:item.file,previewUrl:item.url,body:index===0?body:"",conversationId:activeConversation,recipientProtocolId:activeRecipientProtocolId,status:"queued",progress:0,cancelled:false}))
    pendingUploads.push(...batch)
    uploadQueue.push(...batch)
    selectedFiles=[]
    renderSelectedFiles()
    renderMessages()
    runUploadQueue()
}
$("#terminalModeButton")?.addEventListener("click",()=>setTerminalMode(!terminalMode))
$("#terminalClearButton")?.addEventListener("click",()=>clearTerminal(true))
$("#messageInput")?.addEventListener("input",()=>{if(terminalMode)sendTerminalDraft();else startTyping()})
$("#messageInput")?.addEventListener("keydown",event=>{if(terminalMode&&event.key==="Enter"&&!event.shiftKey){event.preventDefault();commitTerminalLine().catch(error=>logError("terminal-commit",error))}})
$("#messageInput")?.addEventListener("blur",()=>{if(terminalMode)stopTerminalDraft();else stopTyping()})
$("#messageForm")?.addEventListener("submit",async event=>{
    event.preventDefault()
    if(terminalMode){await commitTerminalLine();return}
    stopTyping()
    const input=$("#messageInput"),body=input.value.trim(),button=$("#messageForm button[type=submit]"),files=[...selectedFiles]
    if(!body&&!files.length){toast("Write a message or attach a file.");return}
    if(!activeConversation||!activeRecipientProtocolId||!signalClient){toast("Secure messaging is not ready.");return}
    if(files.length){queueFileUploads(files,body);input.value="";return}
    button.disabled=true
    const payload={body,conversationId:activeConversation,sentAt:Date.now()}
    try{
        const result=await signalClient.send(activeRecipientProtocolId,payload)
        input.value=""
        const saved=await window.UChatE2EE.saveAppMessage({messageId:result.messageId,conversationId:activeConversation,senderId:currentUser.protocolId,content:payload,receivedAt:payload.sentAt,is_mine:true})
        if(!messages.some(item=>item.id===saved.messageId))messages.push({...saved,id:saved.messageId})
        renderMessages()
        refreshSafetyNumber().catch(error=>logError("safety-refresh",error))
        loadConversations().catch(error=>logError("conversation-refresh",error))
    }catch(error){logError("send-failed",error,{conversationId:activeConversation});toast("Message not sent: "+error.message)}
    finally{button.disabled=false}
})
$("#messages")?.addEventListener("click",event=>{
    const batchButton=event.target.closest("[data-upload-batch-action]");if(batchButton){const batch=pendingUploads.filter(item=>item.batchId===batchButton.dataset.batchId);if(batchButton.dataset.uploadBatchAction==="cancel")batch.forEach(task=>cancelPendingUpload(task.id));else batch.filter(task=>task.status==="failed"||task.status==="cancelled").forEach(task=>{task.cancelled=false;task.status="queued";task.progress=0;task.error=null;uploadQueue.push(task)});renderMessages();runUploadQueue();return}
    const button=event.target.closest("[data-upload-action]")
    if(!button)return
    const task=pendingUploads.find(item=>item.id===button.dataset.uploadId)
    if(!task)return
    if(button.dataset.uploadAction==="cancel")cancelPendingUpload(task.id)
    else{task.cancelled=false;task.status="queued";task.progress=0;task.error=null;uploadQueue.push(task);updateUploadBubble(task);runUploadQueue()}
})
async function init(){ensureActivityUI();setUser(null);try{const data=await api("/api/me");setUser(data.user);try{await setupDevice()}catch(error){console.error("[UChat] Legacy key unavailable:",error.message)}connectSocket();if(document.body.classList.contains("chat-page"))await setupSignal();await loadNotifications();await loadPosts();if(document.body.classList.contains("home-page"))await refreshHomeMessageStack();const params=new URLSearchParams(location.search);if(params.has("conversation")&&document.body.classList.contains("chat-page")){const conversations=await loadConversations(),target=conversations.find(item=>item.id===params.get("conversation"));if(target){await openConversation(target.id,target.recipient_public_name,target.recipient_protocol_id);if(params.get("live")==="1")setTerminalMode(true)}history.replaceState({},"",location.pathname)}if(params.has("reply")){const found=await api("/api/users/search?q="+encodeURIComponent(params.get("reply")));if(found.users?.length){const target=found.users[0];const opened=await api("/api/conversations",{method:"POST",body:JSON.stringify({publicName:target.publicName})});await openConversation(opened.conversation.id,target.publicName,target.protocolId);const wall=await api("/api/posts");const post=wall.posts.find(item=>String(item.id)===String(params.get("post")));$("#messageInput").value=post?"Replying to your post: "+post.body+"\n\n": "Replying to your post #"+(params.get("post")||"")+". ";$("#messageInput").focus()}history.replaceState({},"",location.pathname)}}catch(error){if(error.status!==401)logError("init",error,{authenticated:!!currentUser,protocolId:currentUser?.protocolId});setUser(null);if(error.status===401&&document.body.classList.contains("chat-page")){location.replace("/?login=1");return}}await loadPosts()}
init()
