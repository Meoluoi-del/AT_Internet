/* ==========================================================================
   NAC / PTIT IAM — Quản lý chế độ Sáng / Tối (Light / Dark Mode)
   Nạp đồng bộ trong <head> để tránh chớp màn hình (FOUC) khi tải trang.
   Lưu lựa chọn vào localStorage ('nac-theme') và đồng bộ giữa các tab.
   ========================================================================== */
(function () {
  'use strict';

  var STORAGE_KEY = 'nac-theme';
  var DEFAULT_THEME = 'light';

  function normalizeTheme(value) {
    return value === 'dark' ? 'dark' : 'light';
  }

  function readStoredTheme() {
    try {
      return normalizeTheme(window.localStorage.getItem(STORAGE_KEY));
    } catch (err) {
      return DEFAULT_THEME;
    }
  }

  function writeStoredTheme(theme) {
    try {
      window.localStorage.setItem(STORAGE_KEY, theme);
    } catch (err) {
      // Bỏ qua khi trình duyệt chặn localStorage (chế độ riêng tư nghiêm ngặt)
    }
  }

  function getTheme() {
    return normalizeTheme(document.documentElement.getAttribute('data-theme'));
  }

  function tr(text) {
    return (window.nacI18n && typeof window.nacI18n.t === 'function') ? window.nacI18n.t(text) : text;
  }

  function syncButtons(theme) {
    var isDark = theme === 'dark';
    var nextLabel = tr(isDark ? 'Chuyển sang chế độ sáng' : 'Chuyển sang chế độ tối');
    var currentLabel = tr(isDark ? 'Chế độ tối' : 'Chế độ sáng');
    var buttons = document.querySelectorAll('[data-theme-toggle]');
    for (var i = 0; i < buttons.length; i++) {
      var btn = buttons[i];
      btn.setAttribute('aria-checked', isDark ? 'true' : 'false');
      btn.setAttribute('aria-label', nextLabel);
      btn.setAttribute('title', nextLabel);
      var labelEl = btn.querySelector('[data-theme-label]');
      if (labelEl) labelEl.textContent = currentLabel;
    }
  }

  function applyTheme(theme, persist) {
    var next = normalizeTheme(theme);
    document.documentElement.setAttribute('data-theme', next);

    var meta = document.querySelector('meta[name="color-scheme"]');
    if (meta) meta.setAttribute('content', next);

    if (persist) writeStoredTheme(next);
    syncButtons(next);
    return next;
  }

  function toggleTheme() {
    return applyTheme(getTheme() === 'dark' ? 'light' : 'dark', true);
  }

  // Áp dụng ngay trước khi body render
  applyTheme(readStoredTheme(), false);

  window.nacTheme = {
    get: getTheme,
    set: function (theme) { return applyTheme(theme, true); },
    toggle: toggleTheme,
    syncButtons: function () { syncButtons(getTheme()); }
  };

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', function () {
      syncButtons(getTheme());
    });
  } else {
    syncButtons(getTheme());
  }

  // Đồng bộ giữa nhiều tab (Dashboard, QLĐT, E-Library, VPN, Webmail)
  window.addEventListener('storage', function (event) {
    if (event.key === STORAGE_KEY) {
      applyTheme(normalizeTheme(event.newValue), false);
    }
  });

  // Đồng bộ lại khi khôi phục trang từ bfcache
  window.addEventListener('pageshow', function () {
    applyTheme(readStoredTheme(), false);
  });
})();
