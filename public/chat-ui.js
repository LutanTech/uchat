document.addEventListener("DOMContentLoaded",()=>{
  const account=document.getElementById("openAccountOverlay");
  const settings=document.getElementById("openSettingsOverlay");
  const wall=document.getElementById("toggleWallOverlay");
  const session=document.getElementById("openSessionInfo");
  account?.addEventListener("click",()=>{
    const value=document.getElementById("identity")?.textContent?.trim();
    if(value)document.getElementById("overlayPublicHandle").textContent=value;
    document.getElementById("accountOverlay")?.showModal();
  });
  settings?.addEventListener("click",()=>document.getElementById("settingsOverlay")?.showModal());
  wall?.addEventListener("click",()=>document.querySelector("main.layout")?.scrollIntoView({behavior:"smooth"}));
  session?.addEventListener("click",()=>document.getElementById("accountOverlay")?.showModal());
  document.querySelectorAll("[data-close-dialog]").forEach(button=>{
    button.addEventListener("click",()=>document.getElementById(button.dataset.closeDialog)?.close());
  });
});