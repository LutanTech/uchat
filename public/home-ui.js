document.addEventListener('DOMContentLoaded', () => {
      const accountBtn = document.getElementById('openAccountOverlay');
      const settingsBtn = document.getElementById('openSettingsOverlay');
      const accountDialog = document.getElementById('accountOverlay');
      const settingsDialog = document.getElementById('settingsOverlay');
      const identitySpan = document.getElementById('identity');
      const identityFallback = document.getElementById('identityFallback');
      const overlayHandle = document.getElementById('overlayPublicHandle');

      if (accountBtn && accountDialog) {
        accountBtn.addEventListener('click', () => {
          if (identitySpan && !identitySpan.hidden && identitySpan.textContent.trim()) {
            overlayHandle.textContent = identitySpan.textContent.trim();
          }
          accountDialog.showModal();
        });
      }
      if (settingsBtn && settingsDialog) {
        settingsBtn.addEventListener('click', () => settingsDialog.showModal());
      }
      document.querySelectorAll('[data-close-dialog]').forEach(btn => {
        btn.addEventListener('click', () => {
          const target = document.getElementById(btn.getAttribute('data-close-dialog'));
          if (target) target.close();
        });
      });
      if (identitySpan && identityFallback) {
        const observer = new MutationObserver(() => {
          identityFallback.hidden = !identitySpan.hidden && identitySpan.textContent.trim().length > 0;
        });
        observer.observe(identitySpan, { attributes: true, childList: true, characterData: true });
      }
    });
