document.addEventListener("DOMContentLoaded", () => {
  const accountBtn = document.getElementById("openAccountOverlay");
  const settingsBtn = document.getElementById("openSettingsOverlay");
  const wallBtn = document.getElementById("toggleWallOverlay");
  const sessionBtn = document.getElementById("openSessionInfo");
  const chatLayout = document.querySelector(".chat-layout");
  const mobileBack = document.getElementById("mobileBackToList");
  const conversationList = document.getElementById("conversationList");
  const searchResults = document.getElementById("searchResults");
  const activeChat = document.getElementById("activeChat");
  const wallSection = document.getElementById("wallSection");
  const messageInput = document.getElementById("messageInput");
  const messageForm = document.getElementById("messageForm");
  const enterSendCheckbox = document.getElementById("optEnterSend");
  const soundChimeCheckbox = document.getElementById("optSoundChime");
  const identitySpan = document.getElementById("identity");
  const identityFallback = document.getElementById("identityFallback");
  const mobileMenu = document.getElementById("mobileTopMenu");

  document.addEventListener("click", (event) => {
    if (!mobileMenu?.open) return;
    if (!mobileMenu.contains(event.target) || event.target.closest("button, a")) mobileMenu.removeAttribute("open");
  });

  const syncAccountHandle = () => {
    const value = identitySpan?.textContent?.trim();
    const handleEl = document.getElementById("overlayPublicHandle");
    if (handleEl && value) handleEl.textContent = value;
    if (identityFallback) {
      identityFallback.hidden = Boolean(identitySpan && !identitySpan.hidden && value);
    }
  };

  if (identitySpan) {
    const observer = new MutationObserver(syncAccountHandle);
    observer.observe(identitySpan, {
      attributes: true,
      childList: true,
      characterData: true,
      subtree: true
    });
    syncAccountHandle();
  }

  const setMobileView = (view) => {
    if (chatLayout) chatLayout.dataset.mobileView = view;
  };

  accountBtn?.addEventListener("click", () => {
    syncAccountHandle();
    document.getElementById("accountOverlay")?.showModal();
  });

  settingsBtn?.addEventListener("click", () => {
    document.getElementById("settingsOverlay")?.showModal();
  });

  sessionBtn?.addEventListener("click", () => {
    syncAccountHandle();
    document.getElementById("accountOverlay")?.showModal();
  });

  wallBtn?.addEventListener("click", () => {
    if (!wallSection) return;
    if (window.matchMedia("(max-width: 767px)").matches) {
      wallSection.removeAttribute("hidden");
      wallSection.scrollIntoView({ behavior: "smooth", block: "start" });
      return;
    }
    const willShow = wallSection.hasAttribute("hidden");
    wallSection.toggleAttribute("hidden", !willShow);
    if (willShow) wallSection.scrollIntoView({ behavior: "smooth", block: "start" });
  });

  mobileBack?.addEventListener("click", () => setMobileView("list"));

  const maybeOpenMobileThread = (target) => {
    if (!target || !window.matchMedia("(max-width: 767px)").matches) return;
    if (target.closest("button, a, [role='button'], .conversation-item, .search-result")) {
      setTimeout(() => {
        if (activeChat && !activeChat.hidden) setMobileView("thread");
      }, 60);
    }
  };

  conversationList?.addEventListener("click", (e) => maybeOpenMobileThread(e.target));
  searchResults?.addEventListener("click", (e) => maybeOpenMobileThread(e.target));

  if (activeChat) {
    const activeObserver = new MutationObserver(() => {
      if (!activeChat.hidden && window.matchMedia("(max-width: 767px)").matches) {
        setMobileView("thread");
      }
    });
    activeObserver.observe(activeChat, { attributes: true, attributeFilter: ["hidden"] });
  }

  document.querySelectorAll("[data-close-dialog]").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.getElementById(btn.dataset.closeDialog)?.close();
    });
  });

  document.querySelectorAll("dialog").forEach((dialog) => {
    dialog.addEventListener("click", (e) => {
      if (e.target === dialog) {
        dialog.close();
        return;
      }
      const rect = dialog.getBoundingClientRect();
      const outside =
        e.clientX < rect.left ||
        e.clientX > rect.right ||
        e.clientY < rect.top ||
        e.clientY > rect.bottom;
      if (outside) dialog.close();
    });
  });

  const resizeInput = () => {
    if (!messageInput) return;
    const computed = getComputedStyle(messageInput);
    const lineHeight = parseFloat(computed.lineHeight) || 19;
    const padding = (parseFloat(computed.paddingTop) || 0) + (parseFloat(computed.paddingBottom) || 0);
    messageInput.rows = Math.max(1, Math.min(6, Math.ceil((messageInput.scrollHeight - padding) / lineHeight)));
  };

  messageInput?.addEventListener("input", resizeInput);
  messageInput?.addEventListener("keydown", (e) => {
    const enterSends = enterSendCheckbox ? enterSendCheckbox.checked : true;
    if (enterSends && e.key === "Enter" && !e.shiftKey) {
      e.preventDefault();
      messageForm?.requestSubmit();
    }
  });

  messageForm?.addEventListener("submit", () => {
    setTimeout(() => {
      if (messageInput) messageInput.rows = 1;
    }, 0);
  });

  const savedEnter = localStorage.getItem("uchat_enter_send");
  const savedSound = localStorage.getItem("uchat_sound_chime");
  if (enterSendCheckbox && savedEnter !== null) enterSendCheckbox.checked = savedEnter === "true";
  if (soundChimeCheckbox && savedSound !== null) soundChimeCheckbox.checked = savedSound === "true";

  enterSendCheckbox?.addEventListener("change", () => {
    localStorage.setItem("uchat_enter_send", String(enterSendCheckbox.checked));
  });
  soundChimeCheckbox?.addEventListener("change", () => {
    localStorage.setItem("uchat_sound_chime", String(soundChimeCheckbox.checked));
  });
});