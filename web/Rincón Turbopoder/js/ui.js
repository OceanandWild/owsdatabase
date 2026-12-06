/* ==========================================================================
   RINCÓN TURBOPODER — utilidades de interfaz
   ========================================================================== */

(function () {
  'use strict';

  const ESCAPES = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' };

  function escapeHtml(value) {
    return String(value == null ? '' : value).replace(/[&<>"']/g, function (ch) { return ESCAPES[ch]; });
  }

  const moneyFormat = new Intl.NumberFormat('es-AR', { minimumFractionDigits: 0, maximumFractionDigits: 2 });

  function money(value) {
    const n = Number(value);
    if (!Number.isFinite(n)) return '$ 0';
    return '$ ' + moneyFormat.format(n);
  }

  function dateShort(value) {
    if (!value) return '';
    const date = new Date(value);
    if (Number.isNaN(date.getTime())) return '';
    return date.toLocaleDateString('es-AR', { day: '2-digit', month: 'short' });
  }

  function dateLong(value) {
    if (!value) return '';
    const date = new Date(value);
    if (Number.isNaN(date.getTime())) return '';
    return date.toLocaleDateString('es-AR', { day: '2-digit', month: 'long', year: 'numeric' });
  }

  function ratingLabel(rating, count) {
    if (!count) return '<span class="rating">Nuevo</span>';
    return '<span class="rating"><span class="star">★</span><b>' + Number(rating).toFixed(1) + '</b> · ' + count + '</span>';
  }
  const ICONS = {
    search: '<circle cx="11" cy="11" r="7"/><path d="m20 20-3.5-3.5"/>',
    cart: '<path d="M4 4h2l2.4 11.2A2 2 0 0 0 10.3 17H19a2 2 0 0 0 2-1.6L22.5 8H6"/><circle cx="10" cy="20" r="1.4"/><circle cx="18" cy="20" r="1.4"/>',
    arrowLeft: '<path d="M19 12H5"/><path d="m11 18-6-6 6-6"/>',
    arrowRight: '<path d="M5 12h14"/><path d="m13 6 6 6-6 6"/>',
    plus: '<path d="M12 5v14M5 12h14"/>',
    minus: '<path d="M5 12h14"/>',
    trash: '<path d="M4 7h16"/><path d="M9 7V5h6v2"/><path d="M6 7l1 13h10l1-13"/>',
    edit: '<path d="M4 20h4L20 8l-4-4L4 16v4Z"/><path d="m14 6 4 4"/>',
    check: '<path d="m4 12 5 5L20 6"/>',
    close: '<path d="M6 6l12 12M18 6 6 18"/>',
    store: '<path d="M4 10h16"/><path d="M5 10V6h14v4"/><path d="M6 10v10h12V10"/><path d="M10 20v-5h4v5"/>',
    package: '<path d="m12 3 8 4.5v9L12 21l-8-4.5v-9L12 3Z"/><path d="M4 7.5 12 12l8-4.5"/>',
    spark: '<path d="M12 3v5M12 16v5M3 12h5M16 12h5"/>',
    star: '<path d="m12 3 2.8 5.7 6.2.9-4.5 4.4 1.1 6.2-5.6-3-5.6 3 1.1-6.2L3 9.6l6.2-.9L12 3Z"/>',
    upload: '<path d="M12 16V4"/><path d="m7 9 5-5 5 5"/><path d="M4 20h16"/>',
    external: '<path d="M14 4h6v6"/><path d="m20 4-9 9"/><path d="M18 14v6H4V6h6"/>',
    eye: '<path d="M2 12s3.6-7 10-7 10 7 10 7-3.6 7-10 7-10-7-10-7Z"/><circle cx="12" cy="12" r="3"/>',
    volume: '<path d="M11 5 6 9H3v6h3l5 4V5Z"/><path d="M15.5 8.5a5 5 0 0 1 0 7"/><path d="M18.5 6a9 9 0 0 1 0 12"/>',
    pause: '<path d="M9 5v14M15 5v14"/>',
    play: '<path d="m8 5 11 7-11 7V5Z"/>',
    tag: '<path d="M4 4h8l8 8-8 8-8-8V4Z"/><circle cx="8.5" cy="8.5" r="1.4"/>',
    user: '<circle cx="12" cy="8" r="3.6"/><path d="M4.5 20c1.4-4 4.1-6 7.5-6s6.1 2 7.5 6"/>',
    chat: '<path d="M21 11.5a8.4 8.4 0 0 1-9 8.4 9.2 9.2 0 0 1-3.5-.7L3 21l1.8-4.2A8.3 8.3 0 0 1 3.5 11.5 8.4 8.4 0 0 1 12 3a8.4 8.4 0 0 1 9 8.5Z"/><path d="M8 10h8M8 13.5h5"/>',
    send: '<path d="m22 2-7 20-4-9-9-4Z"/><path d="M22 2 11 13"/>',
    phone: '<path d="M22 16.9v3a2 2 0 0 1-2.2 2 19.8 19.8 0 0 1-8.6-3.1 19.5 19.5 0 0 1-6-6A19.8 19.8 0 0 1 2.1 4.2 2 2 0 0 1 4.1 2h3a2 2 0 0 1 2 1.7c.1 1 .4 2 .7 2.9a2 2 0 0 1-.5 2.1L8 10a16 16 0 0 0 6 6l1.3-1.3a2 2 0 0 1 2.1-.5c.9.3 1.9.6 2.9.7a2 2 0 0 1 1.7 2Z"/>',
    video: '<rect x="2" y="6" width="14" height="12" rx="3"/><path d="m16 10 6-3v10l-6-3"/>',
    videoOff: '<path d="m16 10 6-3v10l-6-3"/><path d="M2 6h10a4 4 0 0 1 4 4v4"/><path d="M2 2l20 20"/>',
    mic: '<rect x="9" y="2" width="6" height="11" rx="3"/><path d="M5 10a7 7 0 0 0 14 0"/><path d="M12 17v5M8 22h8"/>',
    micOff: '<path d="M9 9v4a3 3 0 0 0 6 0v-1"/><path d="M15 5a3 3 0 0 0-6 0v2"/><path d="M5 10a7 7 0 0 0 11 5.6"/><path d="M19 10a7 7 0 0 1-.4 2.3"/><path d="M12 17v5M8 22h8"/><path d="M2 2l20 20"/>',
    smile: '<circle cx="12" cy="12" r="9"/><path d="M8 14s1.5 2 4 2 4-2 4-2"/><path d="M9 9h.01M15 9h.01"/>',
    paperclip: '<path d="m21.4 11.6-8.9 8.9a6 6 0 0 1-8.5-8.5l9.5-9.5a4 4 0 0 1 5.7 5.7l-9.5 9.5a2 2 0 0 1-2.8-2.8l8.8-8.8"/>',
    bell: '<path d="M18 8a6 6 0 0 0-12 0c0 7-3 7-3 9h18c0-2-3-2-3-9"/><path d="M10 21h4"/>',
    bellOff: '<path d="M18 8a6 6 0 0 0-9.3-5"/><path d="M6 9c0 7-3 7-3 9h14"/><path d="M10 21h4"/><path d="M2 2l20 20"/>',
    checkCheck: '<path d="m2 12 4 4L16 6"/><path d="m10 16 2 2L22 8"/>',
    clock: '<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>',
    image: '<rect x="3" y="4" width="18" height="16" rx="3"/><circle cx="9" cy="10" r="2"/><path d="m21 15-4-4L5 20"/>',
    inbox: '<path d="M4 4h16v16H4z"/><path d="M4 13h4l2 3h4l2-3h4"/>',
    archive: '<path d="M4 8h16v12H4z"/><path d="M3 4h18v4H3z"/><path d="M10 12h4"/>',
    download: '<path d="M12 3v12"/><path d="m7 10 5 5 5-5"/><path d="M4 21h16"/>'
  };

  function icon(name, size) {
    const path = ICONS[name] || '';
    const px = size || 18;
    return '<svg viewBox="0 0 24 24" width="' + px + '" height="' + px + '" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' + path + '</svg>';
  }

  function toast(message, variant) {
    const stack = document.getElementById('toastStack');
    if (!stack) return;
    const node = document.createElement('div');
    node.className = 'toast' + (variant ? ' ' + variant : '');
    node.innerHTML = '<span>' + escapeHtml(message) + '</span>';
    stack.appendChild(node);
    while (stack.children.length > 3) stack.removeChild(stack.firstElementChild);
    setTimeout(function () {
      node.classList.add('leaving');
      setTimeout(function () { node.remove(); }, 220);
    }, 3800);
  }

  let activeModal = null;

  function closeModal() {
    const root = document.getElementById('modalRoot');
    if (root) root.innerHTML = '';
    document.body.style.overflow = '';
    activeModal = null;
  }
  function modal(innerHtml, options) {
    const settings = options || {};
    const root = document.getElementById('modalRoot');
    if (!root) return { close: function () {} };
    closeModal();
    const title = escapeHtml(settings.title || '');
    const subtitle = settings.subtitle ? '<p>' + escapeHtml(settings.subtitle) + '</p>' : '';
    const label = escapeHtml(settings.label || 'Ventana');
    const sizeClass = settings.size === 'wide' ? ' modal-wide' : '';
    root.innerHTML =
      '<div class="modal-backdrop" data-modal-backdrop>' +
        '<div class="modal' + sizeClass + '" role="dialog" aria-modal="true" aria-label="' + label + '">' +
          '<div class="modal-head">' +
            '<div><h2>' + title + '</h2>' + subtitle + '</div>' +
            '<button class="modal-close" type="button" data-modal-close aria-label="Cerrar">' + icon('close', 16) + '</button>' +
          '</div>' +
          innerHtml +
        '</div>' +
      '</div>';
    document.body.style.overflow = 'hidden';
    activeModal = root.firstElementChild;
    root.querySelectorAll('[data-modal-close]').forEach(function (btn) {
      btn.addEventListener('click', closeModal);
    });
    if (activeModal) {
      activeModal.addEventListener('click', function (event) {
        if (event.target === activeModal && settings.dismissible !== false) closeModal();
      });
      const focusable = activeModal.querySelector('input, textarea, select') || activeModal.querySelector('button');
      if (focusable) setTimeout(function () { focusable.focus(); }, 40);
    }
    return { close: closeModal, element: activeModal };
  }

  document.addEventListener('keydown', function (event) {
    if (event.key === 'Escape' && activeModal) closeModal();
  });

  function confirmDialog(options) {
    const settings = options || {};
    return new Promise(function (resolve) {
      const btnClass = settings.danger ? 'btn-pink' : 'btn-turbo';
      const label = escapeHtml(settings.confirmLabel || 'Confirmar');
      const body =
        '<p class="muted" style="font-size:14px">' + escapeHtml(settings.text || '') + '</p>' +
        '<div class="modal-foot">' +
          '<button class="btn btn-ghost" type="button" data-modal-close>Cancelar</button>' +
          '<button class="btn ' + btnClass + '" type="button" data-confirm>' + label + '</button>' +
        '</div>';
      const dialog = modal(body, { title: settings.title || '¿Seguro?', label: 'Confirmar' });
      const confirmBtn = document.querySelector('[data-confirm]');
      if (confirmBtn) {
        confirmBtn.addEventListener('click', function () {
          dialog.close();
          resolve(true);
        });
      }
      const backdrop = document.getElementById('modalRoot');
      if (backdrop) {
        backdrop.addEventListener('click', function (event) {
          if (event.target.closest('[data-modal-close]')) resolve(false);
        });
      }
    });
  }

  function skeletonGrid(count) {
    let html = '<div class="loading-block">';
    for (let i = 0; i < (count || 8); i += 1) html += '<div class="skeleton"></div>';
    return html + '</div>';
  }

  function debounce(fn, wait) {
    let timer = null;
    return function () {
      const args = arguments;
      clearTimeout(timer);
      timer = setTimeout(function () { fn.apply(null, args); }, wait || 250);
    };
  }

  function truncate(value, max) {
    const str = String(value || '');
    return str.length > max ? str.slice(0, max - 1).trimEnd() + '…' : str;
  }
  function productTile(product, options) {
    const opts = options || {};
    const out = Number(product.stock) <= 0;
    const flag = out
      ? '<span class="product-flag out">Agotado</span>'
      : (Number(product.stock) <= 3 ? '<span class="product-flag low">Quedan ' + product.stock + '</span>' : '');
    const media = product.imageUrl
      ? '<img src="' + escapeHtml(product.imageUrl) + '" alt="' + escapeHtml(product.name) + '" loading="lazy" />'
      : '<span class="tile-emoji" aria-hidden="true">' + escapeHtml(product.emoji || '📦') + '</span>';
    const rating = product.reviewCount ? ratingLabel(product.rating, product.reviewCount) : '';
    const addButton = opts.hideAdd ? '' :
      '<button class="add-btn" type="button" data-action="add" data-id="' + product.id + '"' + (out ? ' disabled' : '') + '>' +
      icon('plus', 14) + 'Agregar</button>';
    return (
      '<article class="product-card">' +
        '<a class="product-media" href="#/producto/' + product.id + '" style="--glow:' + escapeHtml(product.storeAccent || '#d9ff3c') + '">' +
          flag + media +
        '</a>' +
        '<div class="product-body">' +
          '<a class="product-store" href="#/tienda/' + escapeHtml(product.storeSlug) + '">' +
            (product.storeEmoji ? '<span aria-hidden="true">' + escapeHtml(product.storeEmoji) + '</span>' : '') +
            escapeHtml(product.storeName) +
          '</a>' +
          '<h3 class="product-title"><a href="#/producto/' + product.id + '">' + escapeHtml(product.name) + '</a></h3>' +
          rating +
          '<div class="product-foot">' +
            '<span class="price">' + money(product.price) + '</span>' +
            addButton +
          '</div>' +
        '</div>' +
      '</article>'
    );
  }

  function storeCard(store) {
    return (
      '<a class="store-card" href="#/tienda/' + escapeHtml(store.slug) + '" style="--accent:' + escapeHtml(store.accent) + '">' +
        '<div class="store-top">' +
          (store.emoji ? '<span class="store-emoji" aria-hidden="true">' + escapeHtml(store.emoji) + '</span>' : '') +
          '<div><div class="store-name">' + escapeHtml(store.name) + '</div></div>' +
        '</div>' +
        '<p class="store-tagline">' + escapeHtml(truncate(store.tagline || store.description || '', 96)) + '</p>' +
        '<div class="store-foot">' +
          '<span class="mini">' + icon('package', 14) + (store.productCount || 0) + (store.productCount === 1 ? ' producto' : ' productos') + '</span>' +
          (store.reviewCount ? '<span class="mini">' + ratingLabel(store.rating, store.reviewCount) + '</span>' : '') +
        '</div>' +
      '</a>'
    );
  }
  function orderCard(order, options) {
    const opts = options || {};
    const items = (order.items || []).map(function (item) {
      const variant = [item.size, item.color].filter(Boolean).join(' · ');
      return '<span>' + item.qty + ' × ' + escapeHtml(item.name) +
        (variant ? ' <span class="order-variant">' + escapeHtml(variant) + '</span>' : '') +
        ' <span class="muted">· ' + money(Number(item.price) * Number(item.qty)) + '</span></span>';
    }).join('');
    const statuses = ['pendiente', 'confirmado', 'enviado', 'entregado', 'cancelado'];
    const paymentStatus = String(order.paymentStatus || 'offline').toLowerCase();
    const payLabel = paymentStatus === 'paid'
      ? 'Pagado'
      : (paymentStatus === 'pending'
        ? 'MP pendiente'
        : (paymentStatus === 'rejected' || paymentStatus === 'cancelled'
          ? 'Pago rechazado'
          : (paymentStatus === 'refunded' || paymentStatus === 'charged_back' ? 'Reembolsado' : 'A coordinar')));
    const payClass = paymentStatus === 'paid' ? 'is-paid' : (paymentStatus === 'pending' ? 'is-pending' : (paymentStatus === 'rejected' || paymentStatus === 'cancelled' ? 'is-bad' : ''));
    const selector = opts.editable
      ? '<select class="status-select" data-action="order-status" data-id="' + order.id + '">' +
        statuses.map(function (status) {
          return '<option value="' + status + '"' + (order.status === status ? ' selected' : '') + '>' + status.charAt(0).toUpperCase() + status.slice(1) + '</option>';
        }).join('') +
        '</select>'
      : '<span class="status-pill ' + escapeHtml(order.status) + '">' + escapeHtml(order.status) + '</span>';

    return (
      '<div class="order-card">' +
        '<div class="order-top">' +
          '<div>' +
            '<div class="order-code">' + escapeHtml(order.code) + '</div>' +
            '<div class="tiny muted">' + escapeHtml(order.storeName) + ' · ' + dateShort(order.createdAt) + '</div>' +
          '</div>' +
          selector +
        '</div>' +
        '<div class="order-items">' + items + '</div>' +
        '<div class="order-pay"><span class="pay-pill ' + payClass + '">' + payLabel + '</span><span class="tiny muted">' + (order.paymentMethod === 'mercadopago' ? 'Mercado Pago' : 'Pago a coordinar') + '</span></div>' +
        '<div class="order-bottom">' +
          '<span class="tiny muted">' + escapeHtml(order.buyerName) + ' · ' + escapeHtml(order.buyerEmail) + '</span>' +
          '<strong>' + money(order.subtotal) + '</strong>' +
        '</div>' +
      '</div>'
    );
  }

  function formDataToObject(form) {
    const data = {};
    const fd = new FormData(form);
    fd.forEach(function (value, key) {
      if (typeof File !== 'undefined' && value instanceof File) return;
      data[key] = value;
    });
    return data;
  }

  window.TPUI = {
    escapeHtml: escapeHtml,
    money: money,
    dateShort: dateShort,
    dateLong: dateLong,
    ratingLabel: ratingLabel,
    icon: icon,
    toast: toast,
    modal: modal,
    closeModal: closeModal,
    confirm: confirmDialog,
    skeletonGrid: skeletonGrid,
    debounce: debounce,
    truncate: truncate,
    productTile: productTile,
    storeCard: storeCard,
    orderCard: orderCard,
    formDataToObject: formDataToObject
  };
})();
