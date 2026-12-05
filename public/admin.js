const $=selector=>document.querySelector(selector)
let accounts=[]
const escapeHTML=value=>String(value??"").replace(/[&<>"']/g,char=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[char]))
async function request(url,options={}){
    const response=await fetch(url,{credentials:"same-origin",headers:{"Content-Type":"application/json",...(options.headers||{})},...options})
    const data=await response.json().catch(()=>({}))
    if(!response.ok)throw new Error(data.error||"Request failed.")
    return data
}
function showDashboard(){
    $("#adminLogin").hidden=true
    $("#adminDashboard").hidden=false
    $("#adminLogout").hidden=false
}
function showLogin(){
    $("#adminLogin").hidden=false
    $("#adminDashboard").hidden=true
    $("#adminLogout").hidden=true
}
function date(value){
    if(!value)return "Never"
    return new Date(Number(value)*1000).toLocaleString()
}
function renderAccounts(){
    const query=$("#accountSearch").value.trim().toLowerCase()
    const filtered=accounts.filter(user=>[user.username,user.public_name,String(user.id)].some(value=>String(value||"").toLowerCase().includes(query)))
    $("#accountCount").textContent=accounts.length
    $("#accountRows").innerHTML=filtered.length?filtered.map(user=>'<tr><td><strong>'+escapeHTML(user.username)+'</strong><small>#'+Number(user.id)+'</small></td><td>'+escapeHTML(user.public_name||"")+'</td><td>'+escapeHTML(date(user.created_at))+'</td><td>'+Number(user.device_count||0)+'</td><td><span class="account-state '+(user.active?"active":"inactive")+'">'+(user.active?"Active":"Disabled")+'</span></td><td><button class="account-delete" type="button" data-delete="'+Number(user.id)+'" data-username="'+escapeHTML(user.username)+'">Delete</button></td></tr>').join(""):'<tr><td colspan="6" class="admin-empty">No matching accounts.</td></tr>'
}
async function loadAccounts(){
    $("#adminStatus").textContent="Loading accounts…"
    try{
        const data=await request("/api/admin/users")
        accounts=data.users||[]
        renderAccounts()
        $("#accountCount").textContent=Number(data.total??accounts.length)
        $("#adminStatus").textContent=Number(data.total??accounts.length)+" accounts in "+(data.database||"active database")+" · "+accounts.length+" records returned"
    }catch(error){
        $("#adminStatus").textContent=error.message
        if(error.message.includes("Admin sign in"))showLogin()
    }
}
$("#adminLoginForm").addEventListener("submit",async event=>{
    event.preventDefault()
    const button=event.currentTarget.querySelector("button")
    button.disabled=true
    $("#adminLoginError").textContent=""
    try{
        await request("/api/admin/login",{method:"POST",body:JSON.stringify({password:$("#adminPassword").value})})
        $("#adminPassword").value=""
        showDashboard()
        await loadAccounts()
    }catch(error){$("#adminLoginError").textContent=error.message}
    finally{button.disabled=false}
})
$("#adminLogout").addEventListener("click",async()=>{
    try{await request("/api/admin/logout",{method:"POST",body:"{}"})}catch{}
    showLogin()
})
$("#accountSearch").addEventListener("input",renderAccounts)
$("#refreshAccounts").addEventListener("click",loadAccounts)
$("#accountRows").addEventListener("click",async event=>{
    const button=event.target.closest("[data-delete]")
    if(!button)return
    const id=Number(button.dataset.delete),username=button.dataset.username
    if(!confirm('Permanently delete "'+username+'"? This removes its conversations, messages, posts, keys, devices and sessions. This cannot be undone.'))return
    button.disabled=true
    try{
        const result=await request("/api/admin/users/"+id,{method:"DELETE"})
        accounts=accounts.filter(user=>user.id!==id)
        renderAccounts()
        $("#adminStatus").textContent="Deleted "+result.deleted.username+" ("+result.deleted.publicName+")"
    }catch(error){$("#adminStatus").textContent=error.message;button.disabled=false}
})
request("/api/admin/session").then(()=>{showDashboard();return loadAccounts()}).catch(()=>showLogin())
