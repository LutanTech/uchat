document.getElementById('openAdminSettings')?.addEventListener('click', () => {
  document.getElementById('adminSettingsOverlay')?.showModal();
});
document.querySelectorAll('[data-close-dialog="adminSettingsOverlay"]').forEach(button => {
  button.addEventListener('click', () => document.getElementById('adminSettingsOverlay')?.close());
});
