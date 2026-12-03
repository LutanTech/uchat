import {createSignalProtocolClient} from "@open-e2ee/signal-protocol-sdk"
import {indexedDbStore} from "@open-e2ee/signal-protocol-sdk/local/store/web"

const encoder=new TextEncoder()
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
        return devices.map(device=>({...device,encryptedDeviceName:device.encryptedDeviceName?base64ToBuffer(device.encryptedDeviceName):undefined}))
    }
    async registerDevice(userId,device){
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
        return identity
    }
    async uploadPreKeys(userId,deviceId,keys,identityType="aci"){
        if(userId!==this.userId)throw new Error("You can only publish your own prekeys.")
        await this.request("/e2ee/prekeys",{method:"PUT",body:JSON.stringify({userId,deviceId,keys,identityType})})
    }
    async fetchPreKeyBundle(userId,deviceId,_fetcherUserId,identityType="aci"){
        const {bundle}=await this.request("/e2ee/prekeys/"+encodeURIComponent(userId)+"/"+deviceId+"?type="+identityType)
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
    async send(envelope){
        const body={...envelope,ciphertext:bytesToBase64(envelope.ciphertext)}
        return this.request("/e2ee/envelopes",{method:"POST",body:JSON.stringify(body)})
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
                console.warn("[UChat E2EE] Relay polling failed:",error.message)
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
    const storage=await indexedDbStore()
    const relay=new UChatRelay(userId,socket)
    const client=await createSignalProtocolClient({identity:{userId},adapters:{storage,relay}})
    if(onMessage)client.registerHook("onMessageDecrypted",onMessage)
    return {client,relay,storage}
}
