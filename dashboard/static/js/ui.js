/* ==========================================================================
   NAC / PTIT IAM — Tương tác UI dùng chung
   1. Hiện/ẩn mật khẩu (data-pw-toggle)
   2. Điều khiển Modal chuẩn truy cập (Escape, click nền, focus trap, trả focus)
   3. Navigation drawer di động (data-nav-toggle / data-nav-close)
   4. Sao chép clipboard + toast thông báo (data-copy-target)
   5. Xác nhận trước khi submit form (data-confirm) — thay cho onsubmit="return confirm(...)"
   6. Mở modal hiệu chỉnh chính sách VLAN (data-policy-edit) — thay cho onclick="openEditModal(...)"
   7. Mở modal mở khóa tài khoản (data-unlock-user)
   8. Công tắc chuyển chế độ Sáng / Tối (data-theme-toggle)
   9. Công tắc chuyển ngôn ngữ Tiếng Việt / English (data-lang-toggle)
   Dữ liệu người dùng chỉ được đọc qua dataset/getAttribute và gán qua .value/.textContent
   (không nối chuỗi vào thuộc tính sự kiện inline) để chống XSS.
   ========================================================================== */
(function () {
  'use strict';

  var FOCUSABLE = 'a[href], button:not([disabled]), input:not([disabled]):not([type="hidden"]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';
  var activeModal = null;
  var lastOpener = null;

  function tr(text) {
    return (window.nacI18n && typeof window.nacI18n.t === 'function') ? window.nacI18n.t(text) : text;
  }

  /* ---------- Toast helper ---------- */
  function showToast(message) {
    var existing = document.getElementById('uiToast');
    if (existing) existing.remove();

    var toast = document.createElement('div');
    toast.id = 'uiToast';
    toast.className = 'ui-toast';
    toast.setAttribute('role', 'status');
    toast.setAttribute('aria-live', 'polite');

    var svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
    svg.setAttribute('class', 'icon icon-sm');
    svg.setAttribute('aria-hidden', 'true');
    var use = document.createElementNS('http://www.w3.org/2000/svg', 'use');
    use.setAttribute('href', '#i-check-circle');
    svg.appendChild(use);

    var text = document.createElement('span');
    text.textContent = tr(message);

    toast.appendChild(svg);
    toast.appendChild(text);
    document.body.appendChild(toast);

    window.setTimeout(function () {
      if (toast.parentNode) toast.remove();
    }, 2600);
  }
  window.uiToast = showToast;

  /* ---------- Sidebar mobile drawer ---------- */
  function setNavOpen(open) {
    document.body.classList.toggle('nav-open', open);
    var toggle = document.querySelector('[data-nav-toggle]');
    if (toggle) {
      toggle.setAttribute('aria-expanded', open ? 'true' : 'false');
    }
    if (open) {
      var closeBtn = document.querySelector('[data-nav-close]');
      if (closeBtn) closeBtn.focus({ preventScroll: true });
    } else if (toggle && document.activeElement && document.activeElement.closest('.sidebar')) {
      toggle.focus({ preventScroll: true });
    }
  }

  /* ---------- Accessible Modal manager ---------- */
  function getFocusable(container) {
    return Array.prototype.slice.call(container.querySelectorAll(FOCUSABLE)).filter(function (el) {
      return el.offsetParent !== null;
    });
  }

  function closeModal(modal) {
    if (!modal) return;
    modal.classList.add('hidden');
  }

  function handleModalVisibilityChange(modal) {
    var isHidden = modal.classList.contains('hidden');
    if (!isHidden && activeModal !== modal) {
      lastOpener = document.activeElement;
      activeModal = modal;
      document.body.style.overflow = 'hidden';
      var focusables = getFocusable(modal);
      var firstField = modal.querySelector('input:not([type="hidden"]):not([disabled]), select:not([disabled]), textarea:not([disabled])');
      if (firstField && firstField.offsetParent !== null) {
        firstField.focus({ preventScroll: true });
      } else if (focusables.length) {
        focusables[0].focus({ preventScroll: true });
      }
    } else if (isHidden && activeModal === modal) {
      activeModal = null;
      document.body.style.overflow = '';
      if (lastOpener && typeof lastOpener.focus === 'function' && document.contains(lastOpener)) {
        lastOpener.focus({ preventScroll: true });
      }
      lastOpener = null;
    }
  }

  function observeModals() {
    var modals = document.querySelectorAll('.modal');
    if (!modals.length || typeof MutationObserver === 'undefined') return;
    modals.forEach(function (modal) {
      var observer = new MutationObserver(function () {
        handleModalVisibilityChange(modal);
      });
      observer.observe(modal, { attributes: true, attributeFilter: ['class'] });
    });
  }

  /* ---------- Policy edit modal (data-policy-edit) ---------- */
  function setFieldValue(id, value) {
    var field = document.getElementById(id);
    if (field) field.value = value == null ? '' : String(value);
  }

  function openPolicyEditModal(btn) {
    var modal = document.getElementById('modalEditPolicy');
    if (!modal) return;
    var group = btn.getAttribute('data-group') || '';
    setFieldValue('edit_group_name', group);
    setFieldValue('display_group_name', group);
    setFieldValue('edit_vlan_id', btn.getAttribute('data-vlan-id'));
    setFieldValue('edit_vlan_name', btn.getAttribute('data-vlan-name'));
    setFieldValue('edit_session_timeout', btn.getAttribute('data-session-timeout'));
    setFieldValue('edit_idle_timeout', btn.getAttribute('data-idle-timeout'));
    modal.classList.remove('hidden');
  }

  /* ---------- Event delegation ---------- */
  document.addEventListener('click', function (event) {
    // 0. Công tắc chuyển đổi Dark / Light Mode
    var themeToggle = event.target.closest('[data-theme-toggle]');
    if (themeToggle) {
      if (window.nacTheme && typeof window.nacTheme.toggle === 'function') {
        window.nacTheme.toggle();
      }
      return;
    }

    // 0a. Công tắc chuyển đổi ngôn ngữ VI / EN
    var langToggle = event.target.closest('[data-lang-toggle]');
    if (langToggle) {
      if (window.nacI18n && typeof window.nacI18n.toggle === 'function') {
        window.nacI18n.toggle();
      }
      return;
    }

    // 1. Toggle hiện/ẩn mật khẩu
    var pwToggle = event.target.closest('[data-pw-toggle]');
    if (pwToggle) {
      var wrap = pwToggle.closest('.input-wrap');
      var input = wrap ? wrap.querySelector('input') : null;
      if (!input) return;

      var show = input.type === 'password';
      input.type = show ? 'text' : 'password';

      pwToggle.setAttribute('aria-pressed', show ? 'true' : 'false');
      pwToggle.setAttribute('aria-label', tr(show ? 'Ẩn mật khẩu' : 'Hiện mật khẩu'));

      var use = pwToggle.querySelector('use');
      if (use) use.setAttribute('href', show ? '#i-eye-off' : '#i-eye');
      pwToggle.focus({ preventScroll: true });
      return;
    }

    // 2. Mở/đóng sidebar mobile
    if (event.target.closest('[data-nav-toggle]')) {
      setNavOpen(!document.body.classList.contains('nav-open'));
      return;
    }
    if (event.target.closest('[data-nav-close]')) {
      setNavOpen(false);
      return;
    }

    // 3. Click ra nền modal để đóng
    if (event.target.classList && event.target.classList.contains('modal')) {
      closeModal(event.target);
      return;
    }

    // 3a. Mở modal hiệu chỉnh chính sách VLAN
    var policyBtn = event.target.closest('[data-policy-edit]');
    if (policyBtn) {
      openPolicyEditModal(policyBtn);
      return;
    }

    // 3b. Mở modal mở khóa tài khoản (hàm openUnlockModal định nghĩa tại users.html)
    var unlockBtn = event.target.closest('[data-unlock-user]');
    if (unlockBtn) {
      if (typeof window.openUnlockModal === 'function') {
        window.openUnlockModal(
          unlockBtn.getAttribute('data-uid') || '',
          unlockBtn.getAttribute('data-cn') || '',
          unlockBtn.getAttribute('data-group') || ''
        );
      }
      return;
    }

    // 4. Sao chép clipboard với phản hồi inline
    var copyBtn = event.target.closest('[data-copy-target]');
    if (copyBtn) {
      var targetEl = document.getElementById(copyBtn.getAttribute('data-copy-target'));
      if (!targetEl) return;
      var value = (targetEl.textContent || targetEl.value || '').trim();
      if (!value) return;

      var labelEl = copyBtn.querySelector('span');
      var originalLabel = labelEl ? labelEl.textContent : '';
      var done = function () {
        if (labelEl) labelEl.textContent = tr('Đã chép');
        showToast('Đã sao chép khóa bí mật vào bộ nhớ tạm.');
        window.setTimeout(function () {
          if (labelEl) labelEl.textContent = originalLabel;
        }, 1800);
      };

      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(value).then(done).catch(function () {
          showToast('Không thể sao chép tự động, vui lòng bôi đen để copy.');
        });
      } else {
        var ta = document.createElement('textarea');
        ta.value = value;
        ta.style.position = 'fixed';
        ta.style.opacity = '0';
        document.body.appendChild(ta);
        ta.select();
        try {
          document.execCommand('copy');
          done();
        } catch (err) {
          showToast('Không thể sao chép tự động, vui lòng bôi đen để copy.');
        }
        ta.remove();
      }
    }
  });

  /* ---------- Xác nhận submit form (data-confirm) ---------- */
  // Capture phase để chạy trước mọi handler khác; thông điệp là văn bản thuần từ thuộc tính data-*.
  document.addEventListener('submit', function (event) {
    var form = event.target;
    if (!form || typeof form.getAttribute !== 'function') return;
    var message = form.getAttribute('data-confirm');
    if (message === null) return;
    if (!window.confirm(tr(message))) {
      event.preventDefault();
      event.stopImmediatePropagation();
    }
  }, true);

  /* ---------- Keyboard: Escape + Tab focus trap ---------- */
  document.addEventListener('keydown', function (event) {
    if (event.key === 'Escape') {
      if (activeModal) {
        event.preventDefault();
        closeModal(activeModal);
        return;
      }
      if (document.body.classList.contains('nav-open')) {
        event.preventDefault();
        setNavOpen(false);
        return;
      }
    }

    if (event.key === 'Tab' && activeModal) {
      var focusables = getFocusable(activeModal);
      if (!focusables.length) return;
      var first = focusables[0];
      var last = focusables[focusables.length - 1];
      if (event.shiftKey && document.activeElement === first) {
        event.preventDefault();
        last.focus();
      } else if (!event.shiftKey && document.activeElement === last) {
        event.preventDefault();
        first.focus();
      }
    }
  });

  /* ---------- Auto-close nav drawer on resize to desktop ---------- */
  window.addEventListener('resize', function () {
    if (window.innerWidth >= 1000 && document.body.classList.contains('nav-open')) {
      setNavOpen(false);
    }
  });

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', observeModals);
  } else {
    observeModals();
  }
})();
