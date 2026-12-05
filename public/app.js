const $=selector=>document.querySelector(selector)
const dialog=$("#authDialog"),authForm=$("#authForm"),postForm=$("#postForm"),postsEl=$("#posts")
let mode="login",currentUser=null,socket=null,signalClient=null,signalClose=null,activeConversation=null,activeRecipient=null,activeRecipientProtocolId=null,device=null,activeAesKey=null,messages=[],conversationPeers=new Map(),identityTrusted=false,typingTimer=null,typingIndicatorTimer=null,typingActive=false
const encoder=new TextEncoder(),decoder=new TextDecoder()
const b64=buffer=>btoa(String.fromCharCode(...new Uint8Array(buffer)))
const unb64=value=>Uint8Array.from(atob(value),char=>char.charCodeAt(0))
function escapeHTML(value){return String(value).replace(/[&<>"']/g,char=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[char]))}
function logError(scope,error,details={}){console.error("[UChat]["+scope+"]",error instanceof Error?{name:error.name,message:error.message,stack:error.stack,...details}:{error,...details})}
window.addEventListener("error",event=>logError("window",event.error||event.message,{filename:event.filename,lineno:event.lineno,colno:event.colno}))
window.addEventListener("unhandledrejection",event=>logError("unhandled-rejection",event.reason))
function toast(message){const el=$("#toast");el.textContent=message;el.classList.add("show");setTimeout(()=>el.classList.remove("show"),2400)}
async function api(url,options={}){const method=(options.method||"GET").toUpperCase();try{console.debug("[UChat][API] Request",method,url);const response=await fetch(url,{credentials:"same-origin",headers:{"Content-Type":"application/json",...(options.headers||{})},...options});const raw=await response.text();let data;try{data=raw?JSON.parse(raw):{}}catch(error){logError("api-json",error,{method,url,status:response.status,response:raw.slice(0,2000)});throw new Error("Server returned invalid JSON ("+response.status+").")}if(!response.ok){const error=new Error(data.error||"Request failed ("+response.status+").");logError("api",error,{method,url,status:response.status,response:data});throw error}console.debug("[UChat][API] Success",method,url,response.status);return data}catch(error){logError("api-network",error,{method,url});throw error}}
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
    console.info("[UChat][E2EE] Initializing Signal Protocol",{protocolId:currentUser?.protocolId,socketConnected:!!socket?.connected,bundleLoaded:!!window.UChatE2EE?.createUChatE2EE})
    if(!window.UChatE2EE?.createUChatE2EE)throw new Error("The Signal Protocol browser bundle is missing. Run npm install to build it.")
    const result=await window.UChatE2EE.createUChatE2EE(currentUser.protocolId,socket,async message=>{
        console.debug("[UChat][E2EE] Decrypted incoming envelope",{senderId:message?.senderId,messageId:message?.messageId})
        let payload
        try{payload=typeof message.content==="string"?JSON.parse(message.content):message.content}catch(error){logError("incoming-payload-parse",error,{messageId:message?.messageId,contentType:typeof message?.content,contentLength:typeof message?.content==="string"?message.content.length:null});return}
        if(payload?.dataMessage&&typeof payload.dataMessage==="object")payload=payload.dataMessage
        if(!payload||typeof payload.body!=="string"||typeof payload.conversationId!=="string"){
            console.warn("[UChat][E2EE] Decrypted message has an invalid application payload",{messageId:message?.messageId,contentType:typeof message?.content,contentLength:typeof message?.content==="string"?message.content.length:null,payloadType:typeof payload,payloadKeys:payload&&typeof payload==="object"?Object.keys(payload).join(","): "",nestedKeys:payload&&typeof payload==="object"?JSON.stringify(Object.fromEntries(Object.entries(payload).filter(([,value])=>value&&typeof value==="object"&&!Array.isArray(value)).map(([key,value])=>[key,Object.keys(value)]))):null,hasBody:typeof payload?.body==="string",conversationIdType:typeof payload?.conversationId})
            return
        }
        let expectedSender=conversationPeers.get(payload.conversationId)
        if(!expectedSender){
            try{await loadConversations();expectedSender=conversationPeers.get(payload.conversationId)}
            catch(error){logError("incoming-conversation-refresh",error,{conversationId:payload.conversationId,messageId:message?.messageId});return}
        }
        if(expectedSender!==message.senderId){
            console.warn("[UChat][E2EE] Decrypted message rejected by conversation membership check",{messageId:message?.messageId,conversationId:payload.conversationId,senderId:message?.senderId,expectedSender:expectedSender||null})
            return
        }
        let saved
        try{saved=await window.UChatE2EE.saveAppMessage({...message,conversationId:payload.conversationId,content:payload,is_mine:false})}catch(error){logError("incoming-local-save",error,{messageId:message?.messageId,conversationId:payload.conversationId});throw error}
        if(activeConversation===saved.conversationId&&!messages.some(item=>item.id===saved.messageId)){
            messages.push({...saved,id:saved.messageId,body:saved.body,is_mine:false})
            renderMessages()
            refreshSafetyNumber().catch(()=>{})
        }
        loadConversations().catch(()=>{})
    })
    signalClient=result.client
    signalClose=result.close
    console.info("[UChat][E2EE] Signal Protocol client initialized")
    try{
        await loadConversations()
        signalClient.startRelaySubscription()
    }catch(error){
        logError("e2ee-startup",error,{protocolId:currentUser?.protocolId})
        await signalClose?.()
        signalClose=null
        signalClient=null
        throw error
    }
}
function setUser(user){currentUser=user;$("#identity").hidden=!user;$("#identity").textContent=user?user.publicName:"";$("#logout").hidden=!user;$("#openAuth").hidden=!!user;postForm.hidden=!user;$("#wallHint").hidden=!!user;$("#chat").hidden=!user}
function setMode(next){mode=next;$("#authTitle").textContent=mode==="login"?"Sign in":"Create your account";$("#authDescription").textContent=mode==="login"?"Your username and password are private.":"Choose a username and a strong password.";$("#authSubmit").textContent=mode==="login"?"Sign in":"Create account";$("#password").autocomplete=mode==="login"?"current-password":"new-password";$("#switchAuth").textContent=mode==="login"?"Create an account":"Sign in instead";$("#authError").textContent=""}
function timeAgo(timestamp){const seconds=Math.max(0,Math.floor(Date.now()/1000)-timestamp);if(seconds<60)return "just now";if(seconds<3600)return Math.floor(seconds/60)+"m ago";if(seconds<86400)return Math.floor(seconds/3600)+"h ago";return "expired"}
function renderPosts(posts){if(!posts.length){postsEl.innerHTML='<div class="empty">Nothing on the wall yet. Be the first to say something.</div>';return}postsEl.innerHTML=posts.map(post=>'<article class="post"><div class="post-head"><span class="post-name">'+escapeHTML(post.public_name)+'</span><span class="post-time">'+timeAgo(post.created_at)+'</span></div><p class="post-body">'+escapeHTML(post.body)+'</p>'+(currentUser&&currentUser.publicName===post.public_name?'<div class="post-actions"><button class="post-delete" data-delete="'+Number(post.id)+'">Delete post</button></div>':"")+'</article>').join("")}
async function loadPosts(){try{const data=await api("/api/posts");renderPosts(data.posts)}catch{postsEl.innerHTML='<div class="empty">Could not load the wall.</div>'}}
async function loadConversations(){const data=await api("/api/conversations");conversationPeers=new Map(data.conversations.map(item=>[item.id,item.recipient_protocol_id]));const el=$("#conversationList");if(!data.conversations.length){el.innerHTML='<div class="empty">No conversations yet. Search for a public name above.</div>';return}el.innerHTML=data.conversations.map(c=>'<button class="conversation-item '+(activeConversation===c.id?"active":"")+'" data-conversation="'+c.id+'" data-protocol="'+escapeHTML(c.recipient_protocol_id)+'"><strong>'+escapeHTML(c.recipient_public_name)+'</strong><small>'+(c.last_message_at?"Last message "+timeAgo(c.last_message_at):"Start a conversation")+'</small></button>').join("")}
async function findUsers(query){const data=await api("/api/users/search?q="+encodeURIComponent(query));const el=$("#searchResults");el.innerHTML=data.users.length?data.users.map(user=>'<button class="user-result" data-user="'+escapeHTML(user.publicName)+'"><strong>'+escapeHTML(user.publicName)+'</strong><small>Open this user ID</small></button>').join(""):'<div class="empty">No matching public names.</div>'}
async function createConversation(publicName){const data=await api("/api/conversations",{method:"POST",body:JSON.stringify({publicName})});await loadConversations();await openConversation(data.conversation.id,data.conversation.recipient.publicName,data.conversation.recipient.protocolId)}
async function getConversationKey(conversationId,recipient){
    const cached=await vaultGet("conversationKeys",conversationId);if(cached)return cached
    const own=await api("/api/conversations/"+conversationId+"/key-envelope")
    if(own.envelope){const raw=await crypto.subtle.decrypt({name:"RSA-OAEP"},device.privateKey,unb64(own.envelope));const key=await crypto.subtle.importKey("raw",raw,{name:"AES-GCM"},false,["encrypt","decrypt"]);await vaultPut("conversationKeys",conversationId,key);return key}
    if(own.initialized)throw new Error("This device has no key for this conversation. Restore the original device key to continue.")
    const remote=await api("/api/keys/"+encodeURIComponent(recipient)),remoteFingerprint=await fingerprint(remote.publicKey);$("#keyFingerprint").textContent="Key fingerprint: "+remoteFingerprint+" (unverified)"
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
function renderMessages(){const el=$("#messages");messages.sort((a,b)=>(a.created_at||0)-(b.created_at||0));el.innerHTML=messages.map(m=>'<article class="message '+(m.is_mine?"mine":"")+'">'+escapeHTML(m.body)+'<time>'+new Date((m.created_at||Math.floor(Date.now()/1000))*1000).toLocaleString()+(m.is_mine?(m.read_at?" · Read":m.delivered_at?" · Delivered":" · Sent"):"")+'</time></article>').join("");el.scrollTop=el.scrollHeight}
async function refreshSafetyNumber(){
    identityTrusted=false
    if(!activeRecipientProtocolId||!activeConversation){$("#keyFingerprint").textContent="Recipient identity is unavailable.";return}
    try{
        const {identity}=await api("/api/e2ee/identity/"+encodeURIComponent(activeRecipientProtocolId))
        if(!identity||identity.version!==1||typeof identity.x25519PublicKey!=="string"||typeof identity.ed25519PublicKey!=="string")throw new Error("The recipient has not registered an encryption identity.")
        const canonical=JSON.stringify({version:identity.version,x25519PublicKey:identity.x25519PublicKey,ed25519PublicKey:identity.ed25519PublicKey})
        const digest=await crypto.subtle.digest("SHA-256",encoder.encode(canonical))
        const remoteFingerprint=[...new Uint8Array(digest)].map(value=>value.toString(16).padStart(2,"0")).join("")
        const trustKey="trusted-identity:"+activeRecipientProtocolId
        const trustedFingerprint=await vaultGet("device",trustKey)
        if(trustedFingerprint&&trustedFingerprint!==remoteFingerprint){
            $("#keyFingerprint").textContent="IDENTITY KEY CHANGED. Messaging is blocked."
            return
        }
        if(!trustedFingerprint)await vaultPut("device",trustKey,remoteFingerprint)
        identityTrusted=true
        $("#keyFingerprint").textContent="Identity key "+remoteFingerprint.slice(0,24).match(/.{1,4}/g).join(" ")+" · "+(trustedFingerprint?"Previously trusted":"First use, saved")
    }catch(error){logError("identity-check",error,{recipientProtocolId:activeRecipientProtocolId,conversationId:activeConversation});$("#keyFingerprint").textContent=error.message||"Could not retrieve the recipient identity from the database."}
}
async function openConversation(id,recipient,protocolId){stopTyping();clearTimeout(typingIndicatorTimer);$("#typingIndicator").hidden=true;if(activeConversation&&socket)socket.emit("conversation:leave",activeConversation);activeConversation=id;activeRecipient=recipient;activeRecipientProtocolId=protocolId||null;identityTrusted=false;activeAesKey=null;$("#messageInput").disabled=false;$("#messageForm button").disabled=false;messages=[];$("#chatWelcome").hidden=true;$("#activeChat").hidden=false;$("#chatRecipient").textContent=recipient;$("#keyFingerprint").textContent=signalClient?"Signal Protocol active. Identity not yet verified.":"Signal Protocol unavailable";$("#messages").innerHTML='<div class="empty">Loading conversation…</div>';await loadConversations();if(socket)socket.emit("conversation:join",id);await refreshSafetyNumber();if(device){try{activeAesKey=await getConversationKey(id,recipient);const data=await api("/api/conversations/"+id+"/messages");messages=await Promise.all(data.messages.map(async message=>({...message,body:await decryptMessage(message)})))}catch(error){console.warn("[UChat] Legacy history unavailable:",error.message)}}try{const local=await window.UChatE2EE.loadAppMessages(id);for(const item of local)if(!messages.some(message=>message.id===item.messageId))messages.push({...item,id:item.messageId})}catch(error){console.warn("[UChat] Local history unavailable:",error.message)}renderMessages()}
async function receiveMessage(message){if(!message.is_mine)api("/api/conversations/"+message.conversation_id+"/receipts",{method:"POST",body:JSON.stringify({messageIds:[message.id],status:"delivered"})}).catch(()=>{});loadConversations().catch(()=>{});if(message.conversation_id!==activeConversation)return;const body=await decryptMessage(message);if(!messages.some(item=>item.id===message.id)){messages.push({...message,body});renderMessages()}if(!message.is_mine)api("/api/conversations/"+activeConversation+"/receipts",{method:"POST",body:JSON.stringify({messageIds:[message.id],status:"read"})}).catch(()=>{})}
function startTyping(){if(!activeConversation||!socket?.connected)return;if(!typingActive){typingActive=true;socket.emit("typing:start",activeConversation)}clearTimeout(typingTimer);typingTimer=setTimeout(stopTyping,1300)}
function stopTyping(){clearTimeout(typingTimer);typingTimer=null;if(typingActive&&socket?.connected&&activeConversation)socket.emit("typing:stop",activeConversation);typingActive=false}
function connectSocket(){if(socket)socket.disconnect();if(!window.io)return;socket=io();socket.on("message:new",receiveMessage);socket.on("typing",data=>{if(data.conversationId!==activeConversation)return;clearTimeout(typingIndicatorTimer);$("#typingIndicator").hidden=!data.typing;if(data.typing)typingIndicatorTimer=setTimeout(()=>$("#typingIndicator").hidden=true,2500)});socket.on("connect",()=>{console.info("[UChat][Socket] Connected",{socketId:socket.id});if(activeConversation)socket.emit("conversation:join",activeConversation)});socket.on("message:receipt",receipt=>{if(receipt.conversationId!==activeConversation)return;messages=messages.map(message=>receipt.messageIds.includes(message.id)?{...message,delivered_at:receipt.status==="delivered"?receipt.at:message.delivered_at,read_at:receipt.status==="read"?receipt.at:message.read_at}:message);renderMessages()});socket.on("connect_error",error=>logError("socket-connect",error,{connected:socket.connected}));socket.on("disconnect",reason=>{typingActive=false;clearTimeout(typingTimer);clearTimeout(typingIndicatorTimer);$("#typingIndicator").hidden=true;console.warn("[UChat][Socket] Disconnected",reason)});socket.on("reconnect_attempt",attempt=>console.info("[UChat][Socket] Reconnect attempt",attempt));socket.on("wall:post",loadPosts);socket.on("wall:delete",loadPosts)}
$("#openAuth").addEventListener("click",()=>{setMode("login");dialog.showModal()})
$("#closeAuth").addEventListener("click",()=>dialog.close())
$("#switchAuth").addEventListener("click",()=>setMode(mode==="login"?"register":"login"))
authForm.addEventListener("submit",async event=>{event.preventDefault();$("#authError").textContent="";const button=$("#authSubmit");button.disabled=true;try{const data=await api(mode==="login"?"/api/login":"/api/register",{method:"POST",body:JSON.stringify({username:$("#username").value,password:$("#password").value})});setUser(data.user);dialog.close();authForm.reset();await loadPosts();try{await setupDevice()}catch(error){console.warn("[UChat] Legacy key unavailable:",error.message)}connectSocket();try{await setupSignal()}catch(error){toast("Encrypted messaging could not start: "+error.message)}toast("Welcome to UChat.")}catch(error){$("#authError").textContent=error.message}finally{button.disabled=false}})
$("#logout").addEventListener("click",async()=>{try{await api("/api/logout",{method:"POST",body:"{}"});if(socket)socket.disconnect();await signalClose?.();signalClose=null;signalClient=null;setUser(null);activeConversation=null;activeRecipientProtocolId=null;activeAesKey=null;await loadPosts();toast("Signed out.")}catch(error){toast(error.message)}})
postForm.addEventListener("submit",async event=>{event.preventDefault();const body=$("#postBody").value.trim();if(!body)return;const button=postForm.querySelector("button");button.disabled=true;try{await api("/api/posts",{method:"POST",body:JSON.stringify({body})});$("#postBody").value="";await loadPosts();toast("Your post is live for 24 hours.")}catch(error){toast(error.message)}finally{button.disabled=false}})
postsEl.addEventListener("click",async event=>{const button=event.target.closest("[data-delete]");if(!button)return;try{await api("/api/posts/"+button.dataset.delete,{method:"DELETE"});await loadPosts();toast("Post deleted.")}catch(error){toast(error.message)}})
$("#userSearch").addEventListener("submit",async event=>{event.preventDefault();const query=$("#searchUser").value.trim();if(query.length<3)return;try{await findUsers(query)}catch(error){toast(error.message)}})
$("#searchResults").addEventListener("click",async event=>{const button=event.target.closest("[data-user]");if(!button)return;try{await createConversation(button.dataset.user);$("#searchResults").innerHTML="";$("#searchUser").value=""}catch(error){toast(error.message)}})
$("#conversationList").addEventListener("click",async event=>{const button=event.target.closest("[data-conversation]");if(!button)return;const item=button.querySelector("strong").textContent;try{await openConversation(button.dataset.conversation,item,button.dataset.protocol)}catch(error){toast(error.message)}})
$("#messageInput").addEventListener("input",startTyping)
$("#messageInput").addEventListener("blur",stopTyping)
$("#messageInput").addEventListener("keydown",event=>{if(event.key==="Enter"&&!event.shiftKey&&!event.isComposing){event.preventDefault();$("#messageForm").requestSubmit()}})
$("#messageForm").addEventListener("submit",async event=>{
    event.preventDefault()
    stopTyping()
    const input=$("#messageInput"),body=input.value.trim(),button=event.submitter||$("#messageForm button")
    const state={bodyLength:body.length,conversationId:activeConversation,recipientProtocolId:activeRecipientProtocolId,hasSignalClient:!!signalClient,socketConnected:!!socket?.connected,userProtocolId:currentUser?.protocolId,inputDisabled:input.disabled,buttonDisabled:button.disabled}
    console.info("[UChat][SEND] Submit requested",state)
    const missing=[]
    if(!body)missing.push("message body is empty")
    if(!activeConversation)missing.push("no active conversation")
    if(!activeRecipientProtocolId)missing.push("recipient protocol identity is missing")
    if(!signalClient)missing.push("Signal Protocol client is not initialized")
    if(missing.length){const error=new Error("Secure messaging is not ready: "+missing.join("; "));logError("send-precondition",error,state);toast(error.message);return}
    button.disabled=true
    try{
        console.info("[UChat][SEND] Encrypting and submitting message",{conversationId:activeConversation,recipientProtocolId:activeRecipientProtocolId})
        const result=await signalClient.send(activeRecipientProtocolId,{body,conversationId:activeConversation})
        console.info("[UChat][SEND] Relay accepted message",result)
        input.value=""
        try{
            const saved=await window.UChatE2EE.saveAppMessage({messageId:result.messageId,conversationId:activeConversation,senderId:currentUser.protocolId,content:{body,conversationId:activeConversation},receivedAt:Date.now(),is_mine:true})
            if(!messages.some(item=>item.id===saved.messageId))messages.push({...saved,id:saved.messageId})
            renderMessages()
            await refreshSafetyNumber()
            await loadConversations()
        }catch(error){logError("send-local-save",error,{result,conversationId:activeConversation});toast("Message sent, but local history could not be saved: "+error.message)}
    }catch(error){logError("send-failed",error,state);toast("Message not sent: "+error.message)}
    finally{button.disabled=false}
})
async function init(){try{const data=await api("/api/me");setUser(data.user);try{await setupDevice()}catch(error){console.warn("[UChat] Legacy key unavailable:",error.message)}connectSocket();await setupSignal()}catch(error){logError("init",error,{authenticated:!!currentUser,protocolId:currentUser?.protocolId})}await loadPosts()}
init()
