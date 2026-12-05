document.addEventListener("DOMContentLoaded",()=>{
    const account=$("#openAccountOverlay"),settings=$("#openSettingsOverlay"),profile=$("#profileMenuButton"),menu=$("#profileMenu")
    profile?.addEventListener("click",()=>{menu.hidden=!menu.hidden;profile.setAttribute("aria-expanded",String(!menu.hidden))})
    account?.addEventListener("click",()=>{menu.hidden=true;profile?.setAttribute("aria-expanded","false");$("#accountOverlay")?.showModal()})
    settings?.addEventListener("click",()=>{menu.hidden=true;profile?.setAttribute("aria-expanded","false");$("#settingsOverlay")?.showModal()})
    document.querySelectorAll("[data-close-dialog]").forEach(button=>button.addEventListener("click",()=>document.getElementById(button.dataset.closeDialog)?.close()))
    document.addEventListener("keydown",event=>{if(event.key==="Escape"){menu.hidden=true;profile?.setAttribute("aria-expanded","false")}})
})
