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
function renderAccounts(){
    const query=$("#accountSearch").value.trim().toLowerCase()
    const filtered=accounts.filter(user=>[user.username,user.public_name,String(user.id)].some(value=>String(value||"").toLowerCase().includes(query)))
    $("#accountCount").textContent=accounts.length
    $("#accountRows").innerHTML=filtered.length?filtered.map(user=>'<tr><td><strong>'+escapeHTML(user.username)+'</strong><small>#'+Number(user.id)+'</small></td><td>'+escapeHTML(user.public_name||"")+'</td><td>'+Number(user.device_count||0)+'</td><td><span class="account-state '+(user.active?"active":"inactive")+'">'+(user.active?"Active":"Blocked")+'</span></td><td>'+escapeHTML(user.ban_reason||"")+'</td><td>'+(user.active?'<button class="account-delete" type="button" data-ban="'+Number(user.id)+'">Block</button>':'<button class="account-unblock" type="button" data-unban="'+Number(user.id)+'">Unblock</button>')+' <button class="account-delete" type="button" data-delete="'+Number(user.id)+'" data-username="'+escapeHTML(user.username)+'">Delete</button></td></tr>').join(""):'<tr><td colspan="6" class="admin-empty">No matching accounts.</td></tr>'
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
    const ban=event.target.closest("[data-ban]"),unban=event.target.closest("[data-unban]"),remove=event.target.closest("[data-delete]")
    if(ban){const id=Number(ban.dataset.ban),reason=prompt("Why is this account being blocked?","Abusive or disruptive behaviour")||"";if(!confirm("Block this account immediately? Existing sessions will be signed out."))return;ban.disabled=true;try{await request("/api/admin/users/"+id+"/ban",{method:"POST",body:JSON.stringify({reason})});await loadAccounts();$("#adminStatus").textContent="Account blocked."}catch(error){$("#adminStatus").textContent=error.message;ban.disabled=false}return}
    if(unban){const id=Number(unban.dataset.unban);if(!confirm("Restore this account's access?"))return;unban.disabled=true;try{await request("/api/admin/users/"+id+"/unban",{method:"POST",body:"{}"});await loadAccounts();$("#adminStatus").textContent="Account unblocked."}catch(error){$("#adminStatus").textContent=error.message;unban.disabled=false}return}
    if(!remove)return
    const id=Number(remove.dataset.delete),username=remove.dataset.username
    if(!confirm('Permanently delete "'+username+'"? This removes its conversations, posts, keys, devices and sessions. This cannot be undone.'))return
    remove.disabled=true
    try{await request("/api/admin/users/"+id,{method:"DELETE"});accounts=accounts.filter(user=>user.id!==id);renderAccounts();$("#adminStatus").textContent="Account deleted."}catch(error){$("#adminStatus").textContent=error.message;remove.disabled=false}
})
request("/api/admin/session").then(()=>{showDashboard();return loadAccounts()}).catch(()=>showLogin())
