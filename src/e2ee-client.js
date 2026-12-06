import {createSignalProtocolClient} from "@open-e2ee/signal-protocol-sdk"
import {indexedDbStore} from "@open-e2ee/signal-protocol-sdk/local/store/web"

const encoder=new TextEncoder()
let uploadProgressListener=null
const activeUploadXhrs=new Set()
export function cancelCurrentUpload(){for(const xhr of activeUploadXhrs)if(xhr.readyState!==XMLHttpRequest.DONE)xhr.abort()}
export function setUploadProgressListener(listener){uploadProgressListener=typeof listener==="function"?listener:null}
function openAppDatabase(){
    return new Promise((resolve,reject)=>{
        const request=indexedDB.open("uchat-e2ee-app",2)
        request.onupgradeneeded=()=>{
            const db=request.result
            if(!db.objectStoreNames.contains("messages")){
                const store=db.createObjectStore("messages",{keyPath:"messageId"})
                store.createIndex("conversationId","conversationId")
                store.createIndex("conversationReceivedAt",["conversationId","receivedAt"])
            }else{const store=request.transaction.objectStore("messages");if(!store.indexNames.contains("conversationReceivedAt"))store.createIndex("conversationReceivedAt",["conversationId","receivedAt"])}
            if(!db.objectStoreNames.contains("keys"))db.createObjectStore("keys")
        }
        request.onsuccess=()=>resolve(request.result)
        request.onerror=()=>reject(request.error)
    })
}
function idbRequest(request){
    return new Promise((resolve,reject)=>{
        request.onsuccess=()=>resolve(request.result)
        request.onerror=()=>reject(request.error)
    })
}
async function appEncryptionKey(db){
    if(!navigator.locks)throw new Error("This browser lacks the required cross tab encryption lock.")
    return navigator.locks.request("uchat-e2ee-app-key",async()=>{
        const tx=db.transaction("keys","readonly")
        let key=await idbRequest(tx.objectStore("keys").get("message-key"))
        if(key)return key
        key=await crypto.subtle.generateKey({name:"AES-GCM",length:256},false,["encrypt","decrypt"])
        const write=db.transaction("keys","readwrite")
        await idbRequest(write.objectStore("keys").put(key,"message-key"))
        return key
    })
}
export async function saveAppMessage(message){
    const payload=typeof message.content==="string"?(()=>{try{return JSON.parse(message.content)}catch{return {body:message.content}}})():message.content||{}
    const normalized={messageId:message.messageId||crypto.randomUUID(),conversationId:payload.conversationId||message.conversationId,senderId:message.senderId,senderDeviceId:message.senderDeviceId||null,body:typeof payload.body==="string"?payload.body:typeof payload.text==="string"?payload.text:"",attachment:payload.attachment&&typeof payload.attachment==="object"?payload.attachment:null,receivedAt:message.receivedAt||Date.now(),is_mine:!!message.is_mine,created_at:Math.floor((message.receivedAt||Date.now())/1000),delivered_at:null,read_at:null}
    if(!normalized.conversationId||!normalized.senderId||(!normalized.body&&!normalized.attachment))throw new Error("Invalid encrypted message content.")
    const db=await openAppDatabase(),key=await appEncryptionKey(db),iv=crypto.getRandomValues(new Uint8Array(12))
    const ciphertext=await crypto.subtle.encrypt({name:"AES-GCM",iv},key,encoder.encode(JSON.stringify(normalized)))
    const record={messageId:normalized.messageId,conversationId:normalized.conversationId,receivedAt:normalized.receivedAt,iv:bytesToBase64(iv),ciphertext:bytesToBase64(new Uint8Array(ciphertext))}
    const tx=db.transaction("messages","readwrite")
    await idbRequest(tx.objectStore("messages").put(record))
    return normalized
}
export async function loadAppMessages(conversationId,before=null,limit=30){
    const db=await openAppDatabase(),key=await appEncryptionKey(db),tx=db.transaction("messages","readonly"),index=tx.objectStore("messages").index("conversationReceivedAt"),upper=before?[conversationId,before.receivedAt]:[conversationId,Number.MAX_SAFE_INTEGER],range=IDBKeyRange.bound([conversationId,0],upper,false,false),records=[]
    await new Promise((resolve,reject)=>{const request=index.openCursor(range,"prev");request.onsuccess=()=>{const cursor=request.result;if(!cursor||records.length>=limit+1){resolve();return}const record=cursor.value;if(!before||record.receivedAt<before.receivedAt||(record.receivedAt===before.receivedAt&&record.messageId<before.messageId))records.push(record);cursor.continue()};request.onerror=()=>reject(request.error)})
    const hasMore=records.length>limit,page=records.slice(0,limit),messages=[]
    for(const record of page){try{const clear=await crypto.subtle.decrypt({name:"AES-GCM",iv:new Uint8Array(base64ToBuffer(record.iv))},key,base64ToBuffer(record.ciphertext));messages.push(JSON.parse(new TextDecoder().decode(clear)))}catch(error){console.error("[UChat E2EE] A local message could not be opened:",error)}}
    messages.sort((a,b)=>a.receivedAt-b.receivedAt)
    const oldest=page[page.length-1]
    return {messages,hasMore,nextCursor:oldest?{receivedAt:oldest.receivedAt,messageId:oldest.messageId}:before}
}
const bytesToBase64=value=>{
    if(typeof value==="string")return value
    const bytes=value instanceof Uint8Array?value:new Uint8Array(value)
    let binary=""
    for(let i=0;i<bytes.length;i+=0x8000)binary+=String.fromCharCode(...bytes.subarray(i,i+0x8000))
    return btoa(binary)
}
const base64ToBuffer=value=>{
    const binary=atob(value),bytes=new Uint8Array(binary.length)
    for(let i=0;i<binary.length;i++)bytes[i]=binary.charCodeAt(i)
    return bytes.buffer
}
const toArrayBuffer=value=>value instanceof ArrayBuffer?value:value?.buffer?.slice(value.byteOffset,value.byteOffset+value.byteLength)

class UChatRelay{
    constructor(userId,socket){
        this.userId=userId
        this.socket=socket
        this.listeners=new Set()
        this.inFlight=new Set()
        this.subscriptions=new Set()
        this.relayConnectionState={state:"stopped",since:Date.now()}
        this.socketConnect=()=>this.setState("connected")
        this.socketDisconnect=()=>this.setState("reconnecting","closed")
    }
    setState(state,reason){
        this.relayConnectionState={state,reason,since:Date.now()}
        for(const listener of this.listeners)listener(this.relayConnectionState)
    }
    async request(path,options={}){
        const response=await fetch("/api"+path,{credentials:"same-origin",headers:{"Content-Type":"application/json",...(options.headers||{})},...options})
        const data=await response.json().catch(()=>({}))
        if(!response.ok)throw new Error(data.error||"The encryption relay request failed.")
        return data
    }
    async getDevices(userId){
        const {devices}=await this.request("/e2ee/devices/"+encodeURIComponent(userId))
        return devices.map(device=>({...device,enabled:!!device.enabled,registered:!!device.registered,linked:!!device.linked,encryptedDeviceName:device.encryptedDeviceName?base64ToBuffer(device.encryptedDeviceName):undefined}))
    }
    async registerDevice(userId,device){
        if(userId!==this.userId)throw new Error("You can only register a device for your signed in account.")
        const existing=await this.getDevices(userId)
        if(existing.length)return existing[0].deviceId
        const {deviceId}=await this.request("/e2ee/devices",{method:"POST",body:JSON.stringify({userId,deviceType:device.deviceType||"web",encryptedDeviceName:device.encryptedDeviceName?bytesToBase64(device.encryptedDeviceName):undefined})})
        return deviceId
    }
    async removeDevice(userId,deviceId){
        if(userId!==this.userId)throw new Error("You can only remove devices from your own account.")
        await this.request("/e2ee/devices/"+deviceId,{method:"DELETE"})
    }
    async provisionIdentityKey(request){
        await this.request("/e2ee/identity",{method:"PUT",body:JSON.stringify({...request,identity:request.identity})})
    }
    async rotateIdentityKey(request){
        await this.request("/e2ee/identity/rotate",{method:"PUT",body:JSON.stringify({...request,expectedCurrentCommitment:bytesToBase64(request.expectedCurrentCommitment)})})
    }
    async getIdentityKey(userId,identityType="aci"){
        const {identity}=await this.request("/e2ee/identity/"+encodeURIComponent(userId)+"?type="+identityType)
        console.groupCollapsed("[UChat E2EE][KEY TRACE] Identity key returned to Signal SDK")
        void ({userId,identityType,identity})
        console.groupEnd()
        return identity
    }
    async uploadPreKeys(userId,deviceId,keys,identityType="aci"){
        if(userId!==this.userId)throw new Error("You can only publish your own prekeys.")
        await this.request("/e2ee/prekeys",{method:"PUT",body:JSON.stringify({userId,deviceId,keys,identityType})})
    }
    async fetchPreKeyBundle(userId,deviceId,_fetcherUserId,identityType="aci"){
        const {bundle}=await this.request("/e2ee/prekeys/"+encodeURIComponent(userId)+"/"+deviceId+"?type="+identityType)
        console.groupCollapsed("[UChat E2EE][KEY TRACE] Prekey bundle returned to Signal SDK")
        void ({userId,deviceId,identityType,bundle})
        console.groupEnd()
        return bundle
    }
    async getPreKeyInventory(userId,deviceId,identityType="aci"){
        return this.request("/e2ee/prekeys/"+encodeURIComponent(userId)+"/"+deviceId+"/inventory?type="+identityType)
    }
    async getPreKeyCount(userId,deviceId,type,identityType="aci"){
        const inventory=await this.getPreKeyInventory(userId,deviceId,identityType)
        return type==="ec"?inventory.ecOneTimePreKeyCount:inventory.kemOneTimePreKeyCount
    }
    async getEcSignedPreKeyMetadata(userId,deviceId,identityType="aci"){
        return (await this.getPreKeyInventory(userId,deviceId,identityType)).ecSignedPreKey
    }
    async getKemLastResortPreKeyMetadata(userId,deviceId,identityType="aci"){
        return (await this.getPreKeyInventory(userId,deviceId,identityType)).kemLastResortPreKey
    }
    async clearStaleKemPreKeys(userId,deviceId,identityType="aci"){
        if(userId!==this.userId)throw new Error("You can only clear your own prekeys.")
        return this.request("/e2ee/prekeys/"+deviceId+"/kem",{method:"DELETE",body:JSON.stringify({identityType})})
    }
    async publishPlannedPreKeys(userId,deviceId,plan,identityType="aci"){
        const inventory=await this.getPreKeyInventory(userId,deviceId,identityType)
        const keys=await plan(inventory)
        if(keys?.length)await this.uploadPreKeys(userId,deviceId,keys,identityType)
    }
    async getActiveDevices(userId){
        const devices=await this.getDevices(userId)
        return devices.map(device=>({userId,deviceId:device.deviceId,registrationId:device.registrationId||0}))
    }
    async uploadEncryptedFile(conversationId,bytes){
        if(!(bytes instanceof Uint8Array)||!bytes.length)throw new Error("Encrypted image data is empty.")
        return new Promise((resolve,reject)=>{
            const xhr=new XMLHttpRequest()
            activeUploadXhrs.add(xhr)
            const cleanup=()=>activeUploadXhrs.delete(xhr)
            xhr.open("POST","/api/e2ee/files?conversationId="+encodeURIComponent(conversationId))
            xhr.withCredentials=true
            xhr.setRequestHeader("Content-Type","application/octet-stream")
            xhr.upload.addEventListener("progress",event=>{if(event.lengthComputable)uploadProgressListener?.(event.loaded,event.total)})
            xhr.addEventListener("load",()=>{cleanup();const data=(()=>{try{return JSON.parse(xhr.responseText)}catch{return {}}})();if(xhr.status>=200&&xhr.status<300)resolve(data);else reject(new Error(data.error||"The encrypted image upload failed."))})
            xhr.addEventListener("error",()=>{cleanup();reject(new Error("The encrypted image upload failed. Check your connection and try again."))})
            xhr.addEventListener("timeout",()=>{cleanup();reject(new Error("The encrypted image upload timed out."))})
            xhr.addEventListener("abort",()=>{cleanup();reject(new Error("The image upload was cancelled."))})
            xhr.timeout=180000
            xhr.send(bytes)
        })
    }
    async send(envelope){
        const body={...envelope,ciphertext:bytesToBase64(envelope.ciphertext)}
        void ("[UChat E2EE][KEY TRACE] Encrypted envelope sent",{targetUserId:body.targetUserId,targetDeviceId:body.targetDeviceId,senderUserId:body.senderUserId,senderDeviceId:body.senderDeviceId,recipientRegistrationId:body.recipientRegistrationId,messageType:body.messageType,ciphertextBytes:envelope.ciphertext?.byteLength??envelope.ciphertext?.length??null})
        return new Promise((resolve,reject)=>{
            const xhr=new XMLHttpRequest()
            activeUploadXhrs.add(xhr)
            const cleanup=()=>activeUploadXhrs.delete(xhr)
            xhr.open("POST","/api/e2ee/envelopes")
            xhr.withCredentials=true
            xhr.setRequestHeader("Content-Type","application/json")
            xhr.upload.addEventListener("progress",event=>{if(event.lengthComputable)uploadProgressListener?.(event.loaded,event.total)})
            xhr.addEventListener("load",()=>{cleanup();const data=(()=>{try{return JSON.parse(xhr.responseText)}catch{return {}}})();if(xhr.status>=200&&xhr.status<300)resolve(data);else reject(new Error(data.error||"The encryption relay request failed."))})
            xhr.addEventListener("error",()=>{cleanup();reject(new Error("The image upload failed. Check your connection and try again."))})
            xhr.addEventListener("timeout",()=>{cleanup();reject(new Error("The image upload timed out."))})
            xhr.addEventListener("abort",()=>{cleanup();reject(new Error("The image upload was cancelled."))})
            xhr.timeout=180000
            xhr.send(JSON.stringify(body))
        })
    }
    async markDelivered(envelopeId){
        const subscription=[...this.subscriptions].find(item=>item.deviceId)
        if(!subscription)throw new Error("No active relay device subscription.")
        await this.request("/e2ee/envelopes/"+encodeURIComponent(envelopeId)+"/ack",{method:"POST",body:JSON.stringify({deviceId:subscription.deviceId})})
    }
    subscribeRelayConnectionState(listener){
        this.listeners.add(listener)
        return ()=>this.listeners.delete(listener)
    }
    subscribe(userId,deviceId,onEnvelope,options={}){
        if(userId!==this.userId)throw new Error("Relay subscription account mismatch.")
        const subscription={deviceId,onEnvelope,options,active:true}
        this.subscriptions.add(subscription)
        const deliver=async envelope=>{
            if(!subscription.active||envelope.targetUserId!==this.userId||envelope.targetDeviceId!==deviceId||this.inFlight.has(envelope.id))return
            this.inFlight.add(envelope.id)
            try{
                options.onBatchStart?.()
                await onEnvelope(envelope)
                options.onBatchEnd?.()
            }finally{this.inFlight.delete(envelope.id)}
        }
        const onSocketEnvelope=envelope=>{deliver(envelope).catch(error=>console.error("[UChat E2EE] Envelope processing failed:",error))}
        const poll=async()=>{
            if(!subscription.active)return
            try{
                const {envelopes}=await this.request("/e2ee/envelopes?deviceId="+deviceId)
                this.setState("connected")
                for(const envelope of envelopes)await deliver(envelope)
            }catch(error){
                this.setState("reconnecting","error")
                console.error("[UChat E2EE] Relay polling failed:",error.message)
            }
        }
        this.socket?.on("e2ee:envelope",onSocketEnvelope)
        this.socket?.on("connect",this.socketConnect)
        this.socket?.on("disconnect",this.socketDisconnect)
        this.setState(this.socket?.connected?"connected":"connecting")
        poll()
        const interval=setInterval(poll,5000)
        const unsubscribe=()=>{
            subscription.active=false
            clearInterval(interval)
            this.socket?.off("e2ee:envelope",onSocketEnvelope)
            this.socket?.off("connect",this.socketConnect)
            this.socket?.off("disconnect",this.socketDisconnect)
            this.subscriptions.delete(subscription)
            if(!this.subscriptions.size)this.setState("stopped")
        }
        subscription.unsubscribe=unsubscribe
        return unsubscribe
    }
}

export async function createUChatE2EE(userId,socket,onMessage){
    if(!userId)throw new Error("The account protocol identity is missing.")
    if(!navigator.locks)throw new Error("This browser lacks the required cross tab encryption lock.")
    void ("[UChat E2EE] Opening account scoped protocol state",{userId})
    let release
    let resolveReady,rejectReady
    const ready=new Promise((resolve,reject)=>{resolveReady=resolve;rejectReady=reject})
    const held=navigator.locks.request("uchat-e2ee-protocol-state:"+userId,{ifAvailable:true},async lock=>{
        if(!lock){rejectReady(new Error("UChat encryption is already active in another tab. Close that tab and retry."));return}
        let storage
        try{
            storage=await indexedDbStore()
            const relay=new UChatRelay(userId,socket)
            const deviceId=await relay.registerDevice(userId,{deviceType:"web"})
            const client=await createSignalProtocolClient({identity:{userId,deviceId},adapters:{storage,relay},protocol:{postQuantum:"required",braid:"required"}})
            if(onMessage)client.registerHook("onMessageDecrypted",onMessage)
            await client.syncToServer()
            const hold=new Promise(resolve=>{release=resolve})
            resolveReady({client,relay,storage,close:async()=>{client.stopRelaySubscription();release?.()}})
            await hold
            await storage.close?.()
        }catch(error){
            if(storage){try{await storage.close?.()}catch{}}
            rejectReady(error)
        }
    })
    held.catch(error=>rejectReady(error))
    return ready
}
