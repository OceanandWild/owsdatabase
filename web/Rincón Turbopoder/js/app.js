/* ==========================================================================
   RINCÓN TURBOPODER — aplicación
   SPA con hash router, carrito local y panel de administración contra la API de OWS.
   ========================================================================== */

(function () {
  'use strict';

  const UI = window.TPUI;
  const Api = window.TPApi;
  const esc = UI.escapeHtml;
  const money = UI.money;
  const icon = UI.icon;

  const CART_KEY = 'turbopoder_cart';
  const PENDING_PAYMENT_KEY = 'turbopoder_pending_payment';
  const SHIPPING = { freeFrom: 5000 };
  const CATEGORY_EMOJI = {
    'Tecnología': '💻', 'Hogar': '🛋️', 'Moda': '👕', 'Comida': '🥐', 'Juguetes': '🧸',
    'Arte': '🎨', 'Deportes': '🛹', 'Música': '🎸', 'Libros': '📚', 'Jardín': '🌿',
    'Coleccionables': '🃏', 'Servicios': '🛠️', 'Otros': '📦'
  };
  const STORE_EMOJIS = ['🧰', '🛸', '🎧', '🌿', '🍊', '🎸', '📚', '🛹', '🎨', '🪴', '☕', '🃏', '👟', '💡', '🧵', '🪐', '🐈', '🐕'];
  const ACCENTS = ['#d9ff3c', '#ff3d8b', '#35e0ff', '#ffb340', '#a78bfa', '#3ddc97', '#ff6b4a', '#f2ead6'];

  const COLOR_SWATCHES = {
    negro: '#151515', blanco: '#f7f5ee', gris: '#9aa0a6', beige: '#e4d5b7', marron: '#7b4b2a',
    rojo: '#e23b3b', rosa: '#f48fb1', azul: '#3b6fe2', celeste: '#7ec8f2', verde: '#3d9c5a',
    amarillo: '#f2d34b', naranja: '#f28a3b', violeta: '#8e5bd9', lila: '#c7a6e8', dorado: '#d4af37',
    plateado: '#c0c4c8', bordo: '#7a1f2b', crema: '#f3ead1', turquesa: '#3ec8c0', multicolor: 'linear-gradient(135deg,#e23b3b,#f2d34b,#3d9c5a,#3b6fe2)'
  };

  function colorSwatch(name) {
    const key = String(name || '').trim().toLowerCase()
      .normalize('NFD').replace(/[\u0300-\u036f]/g, '');
    return COLOR_SWATCHES[key] || '';
  }

  const state = {
    user: Api.getUser(),
    meta: null,
    cart: loadCart(),
    productIndex: {},
    adminCategories: [],
    reviewProduct: null,
    renderSeq: 0,
    lastOrders: readLastOrders(),
    checkoutDraft: {}
  };

  let metaPromise = null;

  /* ----------------------------- accesibilidad ----------------------------- */

  const A11Y_KEY = 'turbopoder_a11y';
  const A11Y_VALUES = {
    text: ['normal', 'grande', 'muy-grande'],
    contrast: ['normal', 'alto'],
    spacing: ['normal', 'amplio'],
    motion: ['normal', 'reducido']
  };
  let a11ySpeech = null;

  function readA11y() {
    const root = document.documentElement;
    const settings = {};
    Object.keys(A11Y_VALUES).forEach(function (key) {
      const value = root.getAttribute('data-a11y-' + key);
      settings[key] = A11Y_VALUES[key].indexOf(value) !== -1 ? value : 'normal';
    });
    return settings;
  }

  function applyA11y(settings, persist) {
    const root = document.documentElement;
    const next = {};
    Object.keys(A11Y_VALUES).forEach(function (key) {
      const value = settings && A11Y_VALUES[key].indexOf(settings[key]) !== -1 ? settings[key] : 'normal';
      next[key] = value;
      root.setAttribute('data-a11y-' + key, value);
    });
    if (persist !== false) {
      try { localStorage.setItem(A11Y_KEY, JSON.stringify(next)); } catch (error) {}
    }
  }

  function setA11y(key, value) {
    if (!A11Y_VALUES[key] || A11Y_VALUES[key].indexOf(value) === -1) return;
    const settings = readA11y();
    settings[key] = value;
    applyA11y(settings);
  }

  function stopA11ySpeech() {
    if (!('speechSynthesis' in window)) return;
    window.speechSynthesis.cancel();
    a11ySpeech = null;
    paintA11ySpeak(false);
  }

  function paintA11ySpeak(speaking) {
    const button = document.querySelector('[data-action="a11y-speak"]');
    if (!button) return;
    button.classList.toggle('is-on', speaking);
    button.setAttribute('aria-pressed', speaking ? 'true' : 'false');
    const label = button.querySelector('span');
    if (label) label.textContent = speaking ? 'Detener lectura' : 'Escuchar esta página';
  }

  function toggleA11ySpeech() {
    if (!('speechSynthesis' in window) || typeof SpeechSynthesisUtterance === 'undefined') {
      UI.toast('Este navegador no puede leer en voz alta.', 'error');
      return;
    }
    if (window.speechSynthesis.speaking) {
      stopA11ySpeech();
      return;
    }
    const view = document.getElementById('view');
    const text = String(view ? view.innerText : document.body.innerText).replace(/\s+/g, ' ').trim().slice(0, 12000);
    if (!text) {
      UI.toast('No hay texto para leer en esta página.', 'info');
      return;
    }
    const utterance = new SpeechSynthesisUtterance(text);
    utterance.lang = 'es-UY';
    utterance.rate = 0.95;
    const voices = window.speechSynthesis.getVoices ? window.speechSynthesis.getVoices() : [];
    const spanish = voices.filter(function (voice) { return /^es/i.test(voice.lang || ''); });
    const preferred = spanish.find(function (voice) { return /-(UY|AR|MX|US|CL|CO|PE|VE|ES)\b/i.test(voice.lang || ''); }) || spanish[0];
    if (preferred) utterance.voice = preferred;
    utterance.onend = function () { a11ySpeech = null; paintA11ySpeak(false); };
    utterance.onerror = function () { a11ySpeech = null; paintA11ySpeak(false); };
    a11ySpeech = utterance;
    window.speechSynthesis.speak(utterance);
    paintA11ySpeak(true);
  }

  function a11yPanelHtml() {
    const current = readA11y();

    function option(setting, value, title, hint, sample) {
      const active = current[setting] === value;
      return '<button class="a11y-option" type="button" data-action="a11y-set" data-setting="' + setting + '" data-value="' + value + '" aria-pressed="' + (active ? 'true' : 'false') + '">' +
        (sample ? '<span class="aa" aria-hidden="true">' + sample + '</span>' : '') +
        '<b>' + title + '</b>' +
        (hint ? '<small>' + hint + '</small>' : '') +
      '</button>';
    }

    return '<div class="a11y-panel">' +
      '<p class="a11y-intro">Ajustá el rincón a tu vista. Se guarda en este dispositivo y se aplica en todo el sitio, incluido el panel de administración.</p>' +
      '<button class="btn btn-ghost a11y-speak" type="button" data-action="a11y-speak" aria-pressed="false">' + icon('volume', 16) + '<span>Escuchar esta página</span></button>' +
      '<p class="a11y-note">La lectura usa la voz del navegador. Si no se escucha, revisá el volumen del dispositivo.</p>' +
      '<fieldset class="a11y-group"><legend>Tamaño del texto</legend><div class="a11y-options">' +
        option('text', 'normal', 'Normal', 'Texto estándar', 'Aa') +
        option('text', 'grande', 'Grande', 'Un poco más grande', 'Aa') +
        option('text', 'muy-grande', 'Muy grande', 'Máxima legibilidad', 'Aa') +
      '</div></fieldset>' +
      '<fieldset class="a11y-group"><legend>Contraste</legend><div class="a11y-options is-two">' +
        option('contrast', 'normal', 'Normal', 'Colores originales') +
        option('contrast', 'alto', 'Alto contraste', 'Texto blanco y bordes marcados') +
      '</div></fieldset>' +
      '<fieldset class="a11y-group"><legend>Espaciado</legend><div class="a11y-options is-two">' +
        option('spacing', 'normal', 'Normal', 'Texto compacto') +
        option('spacing', 'amplio', 'Amplio', 'Más aire entre líneas') +
      '</div></fieldset>' +
      '<fieldset class="a11y-group"><legend>Movimiento</legend><div class="a11y-options is-two">' +
        option('motion', 'normal', 'Normal', 'Animaciones activas') +
        option('motion', 'reducido', 'Reducido', 'Sin movimiento') +
      '</div></fieldset>' +
      '<div class="a11y-actions">' +
        '<button class="btn btn-dark" type="button" data-action="a11y-reset">Restablecer</button>' +
        '<button class="btn btn-turbo" type="button" data-action="a11y-close">Listo</button>' +
      '</div>' +
    '</div>';
  }

  function openA11y() {
    stopA11ySpeech();
    UI.modal(a11yPanelHtml(), {
      title: 'Accesibilidad',
      subtitle: 'Tamaño, contraste y movimiento para ver mejor.',
      label: 'Opciones de accesibilidad'
    });
    setTimeout(function () {
      const first = document.querySelector('.a11y-option');
      if (first) first.focus();
    }, 80);
  }

  /* ------------------------------- carrito -------------------------------- */

  // Cada línea del carrito se identifica por producto + talle + color.
  function cartKey(id, size, color) {
    return String(Number(id)) + '::' + encodeURIComponent(String(size || '')) + '::' + encodeURIComponent(String(color || ''));
  }

  function itemVariant(item) {
    return [item.size, item.color].filter(Boolean).join(' · ');
  }

  function variantStockUsed(id, exceptKey) {
    return state.cart.reduce(function (sum, item) {
      if (Number(item.id) !== Number(id) || item.key === exceptKey) return sum;
      return sum + item.qty;
    }, 0);
  }

  function loadCart() {
    try {
      const raw = localStorage.getItem(CART_KEY);
      const parsed = raw ? JSON.parse(raw) : [];
      if (!Array.isArray(parsed)) return [];
      return parsed.filter(function (item) {
        return item && Number(item.id) > 0 && Number(item.qty) > 0;
      }).map(function (item) {
        const size = String(item.size || '');
        const color = String(item.color || '');
        return {
          key: String(item.key || cartKey(item.id, size, color)),
          id: Number(item.id),
          qty: Math.min(20, Number(item.qty)),
          name: String(item.name || 'Producto'),
          price: Number(item.price) || 0,
          emoji: String(item.emoji || '📦'),
          imageUrl: String(item.imageUrl || ''),
          stock: Number(item.stock) || 0,
          size: size,
          color: color,
          storeId: Number(item.storeId) || 0,
          storeName: String(item.storeName || ''),
          storeSlug: String(item.storeSlug || ''),
          storeAccent: String(item.storeAccent || '#d9ff3c')
        };
      });
    } catch (error) { return []; }
  }

  function saveCart() {
    try { localStorage.setItem(CART_KEY, JSON.stringify(state.cart)); } catch (error) {}
    updateCartBadge();
  }

  function updateCartBadge() {
    const badge = document.getElementById('cartCount');
    if (!badge) return;
    const count = state.cart.reduce(function (sum, item) { return sum + item.qty; }, 0);
    badge.textContent = count > 99 ? '99+' : String(count);
    badge.hidden = count === 0;
  }

  function cartCount() {
    return state.cart.reduce(function (sum, item) { return sum + item.qty; }, 0);
  }

  function cartGroups() {
    const groups = new Map();
    state.cart.forEach(function (item) {
      if (!groups.has(item.storeId)) {
        groups.set(item.storeId, {
          storeId: item.storeId,
          storeName: item.storeName,
          storeSlug: item.storeSlug,
          storeAccent: item.storeAccent,
          lines: [],
          subtotal: 0
        });
      }
      const group = groups.get(item.storeId);
      group.lines.push(item);
      group.subtotal += item.price * item.qty;
    });
    return Array.from(groups.values()).map(function (group) {
      group.freeShipping = group.subtotal >= shippingFreeFrom();
      group.total = group.subtotal;
      return group;
    });
  }

  function cartTotals() {
    const groups = cartGroups();
    const subtotal = groups.reduce(function (sum, g) { return sum + g.subtotal; }, 0);
    const hasShippingCost = groups.some(function (g) { return !g.freeShipping; });
    return { groups: groups, subtotal: subtotal, total: subtotal, hasShippingCost: hasShippingCost };
  }

  function shippingFreeFrom() {
    return state.meta && state.meta.shipping ? Number(state.meta.shipping.freeFrom) : SHIPPING.freeFrom;
  }

  function snapshot(product, options) {
    const opts = options || {};
    const size = String(opts.size || '');
    const color = String(opts.color || '');
    return {
      key: cartKey(product.id, size, color),
      id: Number(product.id),
      name: product.name,
      price: Number(product.price),
      emoji: product.emoji || '📦',
      imageUrl: product.imageUrl || '',
      stock: Number(product.stock) || 0,
      size: size,
      color: color,
      storeId: Number(product.storeId) || 0,
      storeName: product.storeName || '',
      storeSlug: product.storeSlug || '',
      storeAccent: product.storeAccent || '#d9ff3c'
    };
  }

  function addToCart(product, qty, options) {
    const opts = options || {};
    const size = String(opts.size || '');
    const color = String(opts.color || '');
    const key = cartKey(product.id, size, color);
    const stock = Number(product.stock) || 0;
    const existing = state.cart.find(function (item) { return item.key === key; });
    const used = variantStockUsed(product.id, key);
    const available = Math.max(0, (stock || 20) - used);
    if (available <= 0) {
      UI.toast('No queda más stock de ' + product.name + ' para esa combinación.', 'error');
      return false;
    }
    const amount = Math.max(1, Number(qty) || 1);
    if (existing) {
      existing.qty = Math.min(20, available, existing.qty + amount);
    } else {
      const item = snapshot(product, opts);
      item.qty = Math.min(20, available, amount);
      state.cart.push(item);
    }
    saveCart();
    UI.toast(product.name + (size || color ? ' (' + [size, color].filter(Boolean).join(' · ') + ')' : '') + ' entró al carrito.', 'success');
    if (opts.open === false) renderCartDrawer();
    else openCart();
    return true;
  }

  function setCartQty(key, qty) {
    const item = state.cart.find(function (entry) { return entry.key === key; });
    if (!item) return;
    if (qty <= 0) {
      state.cart = state.cart.filter(function (entry) { return entry.key !== key; });
    } else {
      const used = variantStockUsed(item.id, key);
      const available = Math.max(1, (item.stock || 20) - used);
      item.qty = Math.min(20, available, qty);
    }
    saveCart();
    renderCartDrawer();
  }

  function removeFromCart(key) {
    state.cart = state.cart.filter(function (entry) { return entry.key !== key; });
    saveCart();
    renderCartDrawer();
  }

  function isCartOpen() {
    const drawer = document.getElementById('cartDrawer');
    return Boolean(drawer && drawer.classList.contains('is-open'));
  }

  function cartLineHtml(item) {
    return '<article class="cart-line">' +
      '<a class="cart-line-thumb" href="#/producto/' + item.id + '" style="--glow:' + esc(item.storeAccent) + '" aria-hidden="true" tabindex="-1">' +
        (item.imageUrl ? '<img src="' + esc(item.imageUrl) + '" alt="" />' : esc(item.emoji)) +
      '</a>' +
      '<div class="cart-line-copy">' +
        '<a class="cart-line-name" href="#/producto/' + item.id + '">' + esc(item.name) + '</a>' +
        '<span class="cart-line-store">' + esc(item.storeName) + (itemVariant(item) ? ' · <b class="cart-line-variant">' + esc(itemVariant(item)) + '</b>' : '') + '</span>' +
        '<div class="cart-line-qty">' +
          '<button type="button" data-action="cart-minus" data-key="' + esc(item.key) + '" aria-label="Restar uno">−</button>' +
          '<span>' + item.qty + '</span>' +
          '<button type="button" data-action="cart-plus" data-key="' + esc(item.key) + '" aria-label="Sumar uno">+</button>' +
        '</div>' +
      '</div>' +
      '<div class="cart-line-side">' +
        '<strong>' + money(item.price * item.qty) + '</strong>' +
        '<button class="cart-line-remove" type="button" data-action="cart-remove" data-key="' + esc(item.key) + '">Quitar</button>' +
      '</div>' +
    '</article>';
  }

  function cartShippingMeter(totals) {
    if (!totals.groups.length) return '';
    const freeFrom = shippingFreeFrom();
    const pending = totals.groups.filter(function (group) { return !group.freeShipping; });
    if (!pending.length) {
      return '<div class="cart-ship-card is-free">' +
        '<div class="cart-ship-head"><span class="cart-ship-icon">✓</span><div><b>Envío gratis desbloqueado</b><small>Compra desde ' + money(freeFrom) + ': lo absorbe la tienda.</small></div></div>' +
        '<div class="cart-ship-track"><span style="width:100%"></span></div>' +
      '</div>';
    }
    const group = pending.sort(function (a, b) { return (freeFrom - a.subtotal) - (freeFrom - b.subtotal); })[0];
    const remaining = Math.max(0, freeFrom - group.subtotal);
    const progress = Math.max(6, Math.min(99, Math.round((group.subtotal / freeFrom) * 100)));
    const extra = pending.length > 1 ? ' (+' + (pending.length - 1) + ' tienda' + (pending.length > 2 ? 's' : '') + ')' : '';
    return '<div class="cart-ship-card">' +
      '<div class="cart-ship-head"><span class="cart-ship-icon">🚚</span><div><b>Te faltan ' + money(remaining) + ' para envío gratis</b><small>En ' + esc(group.storeName) + extra + ' · gratis desde ' + money(freeFrom) + ' por tienda. Si no llegás, el envío corre por cuenta del cliente y el costo depende de la agencia despachante (Correo Uruguayo, DAC, etc.).</small></div></div>' +
      '<div class="cart-ship-track"><span style="width:' + progress + '%"></span></div>' +
    '</div>';
  }

  function renderCartDrawer() {
    const body = document.getElementById('cartPanelBody');
    const foot = document.getElementById('cartPanelFoot');
    const ship = document.getElementById('cartShip');
    const count = document.getElementById('cartPanelCount');
    if (!body || !foot || !ship || !count) return;
    count.textContent = String(cartCount());

    if (!state.cart.length) {
      ship.hidden = true;
      ship.innerHTML = '';
      body.innerHTML = '<div class="cart-empty">' +
        '<span class="cart-empty-bolt" aria-hidden="true">' + icon('cart', 28) + '</span>' +
        '<h3>Tu carrito está vacío</h3>' +
        '<p>Cuando algo te guste, va a aparecer acá listo para cerrar la compra.</p>' +
        '<a class="btn btn-ghost btn-block" href="#/catalogo">Recorrer el catálogo</a>' +
      '</div>';
      foot.innerHTML = '<button class="cart-keep" type="button" data-action="close-cart">Seguir mirando</button>';
      return;
    }

    const totals = cartTotals();
    ship.hidden = false;
    ship.innerHTML = cartShippingMeter(totals);
    body.innerHTML = '<div class="cart-lines">' + state.cart.map(cartLineHtml).join('') + '</div>' +
      '<p class="cart-pack-note">Cada tienda prepara y envía su parte del pedido.</p>';
    foot.innerHTML = '<div class="cart-totals">' +
        '<div><span>Productos</span><b>' + money(totals.subtotal) + '</b></div>' +
        '<div><span>Envío' + (totals.hasShippingCost ? ' <span class="tiny muted">(según agencia)</span>' : '') + '</span><b class="' + (totals.hasShippingCost ? '' : 'is-free') + '">' + (totals.hasShippingCost ? 'A cargo del cliente' : 'Gratis') + '</b></div>' +
      '</div>' +
      '<div class="cart-total"><span>Total productos</span><strong>' + money(totals.total) + '</strong></div>' +
      '<p class="cart-ship-policy">' + icon('package', 13) + ' Envío gratis desde ' + money(shippingFreeFrom()) + ' por tienda. Si la compra es menor, corre por cuenta del cliente y el costo depende de la agencia despachante (Correo Uruguayo, DAC, etc.). Se paga en destino.</p>' +
      '<a class="btn btn-turbo btn-block" href="#/carrito">Finalizar compra ' + icon('arrowRight', 16) + '</a>' +
      '<button class="cart-keep" type="button" data-action="close-cart">Seguir mirando</button>' +
      '<p class="cart-panel-note">Pagá online con Mercado Pago o coordiná con cada tienda.</p>';
  }

  let cartReturnFocus = null;

  function openCart() {
    const drawer = document.getElementById('cartDrawer');
    const panel = document.getElementById('cartPanel');
    const button = document.getElementById('cartBtn');
    if (!drawer || !panel) return;
    renderCartDrawer();
    cartReturnFocus = document.activeElement;
    drawer.inert = false;
    drawer.classList.add('is-open');
    drawer.setAttribute('aria-hidden', 'false');
    document.body.classList.add('cart-open');
    if (button) button.setAttribute('aria-expanded', 'true');
    window.setTimeout(function () { panel.focus({ preventScroll: true }); }, 40);
  }

  function closeCart(restoreFocus) {
    const drawer = document.getElementById('cartDrawer');
    const button = document.getElementById('cartBtn');
    if (!drawer) return;
    drawer.classList.remove('is-open');
    drawer.setAttribute('aria-hidden', 'true');
    drawer.inert = true;
    document.body.classList.remove('cart-open');
    if (button) button.setAttribute('aria-expanded', 'false');
    if (restoreFocus && cartReturnFocus && document.contains(cartReturnFocus)) {
      try { cartReturnFocus.focus({ preventScroll: true }); } catch (error) {}
    }
    cartReturnFocus = null;
  }

  /* -------------------------------- sesión -------------------------------- */

  function updateAccount() {
    const btn = document.getElementById('accountBtn');
    if (!btn) return;
    const admin = Boolean(state.user && state.user.isAdmin);
    btn.setAttribute('href', '#/admin');
    btn.setAttribute('aria-label', admin ? 'Panel de administración' : 'Acceso de administración');
    btn.classList.toggle('is-user', admin);
  }

  function announceAccount() {
    window.dispatchEvent(new CustomEvent('tp:account', { detail: { user: state.user || null } }));
  }

  function applySession(user, token) {
    state.user = user;
    Api.setSession(token, user);
    updateAccount();
    announceAccount();
  }

  function logout() {
    Api.clearSession();
    state.user = null;
    updateAccount();
    announceAccount();
    UI.toast('Sesión de administración cerrada.', 'success');
    navigate('/admin');
  }

  async function ensureAdmin() {
    if (!Api.getToken()) { state.user = null; updateAccount(); announceAccount(); return null; }
    if (state.user && state.user.isAdmin) return state.user;
    try {
      const data = await Api.me();
      if (!data.isAdmin) {
        Api.clearSession();
        state.user = null;
        updateAccount();
        announceAccount();
        return null;
      }
      const user = Object.assign({}, data.user, { isAdmin: true, isOwner: Boolean(data.isOwner) });
      applySession(user, Api.getToken());
      return user;
    } catch (error) {
      if (error.status === 401 || error.status === 403) {
        Api.clearSession();
        state.user = null;
        updateAccount();
        announceAccount();
      }
    }
    return null;
  }
    /* ------------------------------ utilidades ------------------------------ */

  function invalidateMeta() {
    state.meta = null;
    metaPromise = null;
  }

  async function getMeta() {
    if (state.meta) return state.meta;
    if (!metaPromise) {
      metaPromise = Api.meta().then(function (data) {
        state.meta = data;
        if (isCartOpen()) renderCartDrawer();
        return data;
      }).catch(function (error) {
        metaPromise = null;
        throw error;
      });
    }
    return metaPromise;
  }

  function setView(html) {
    const view = document.getElementById('view');
    view.innerHTML = html;
  }

  function sectionHead(title, subtitle, href, label) {
    return (
      '<div class="section-head">' +
        '<div><h2>' + title + '</h2>' + (subtitle ? '<p>' + subtitle + '</p>' : '') + '</div>' +
        (href ? '<a class="link-arrow" href="' + href + '">' + label + ' ' + icon('arrowRight', 14) + '</a>' : '') +
      '</div>'
    );
  }

  function productGrid(products, options) {
    if (!products.length) return '';
    products.forEach(function (product) { state.productIndex[product.id] = product; });
    return '<div class="product-grid">' + products.map(function (product) {
      return UI.productTile(product, options);
    }).join('') + '</div>';
  }

  function categoryTiles(categories) {
    const items = categories.filter(function (category) { return category !== 'Otros'; });
    return '<div class="cat-strip">' + items.map(function (category) {
      return '<a class="cat-tile" href="#/catalogo?cat=' + encodeURIComponent(category) + '">' +
        '<span class="emoji" aria-hidden="true">' + (CATEGORY_EMOJI[category] || '📦') + '</span>' +
        '<b>' + esc(category) + '</b>' +
        '<small>Ver productos</small>' +
      '</a>';
    }).join('') + '<a class="cat-tile" href="#/catalogo">' +
      '<span class="emoji" aria-hidden="true">🧭</span><b>Todo el catálogo</b><small>Sin filtro</small></a></div>';
  }

  function errorBlock(error, retryLabel) {
    const offline = error && (error.offline || error.name === 'TypeError');
    return '<div class="error-state">' +
      '<span class="emoji" aria-hidden="true">' + (offline ? '📡' : '🧯') + '</span>' +
      '<h3>' + (offline ? 'Se cortó la señal del rincón' : 'Algo se trabó de este lado') + '</h3>' +
      '<p>' + esc(error && error.message ? error.message : 'Probá de nuevo en un rato.') + '</p>' +
      '<button class="btn btn-turbo" type="button" data-action="retry">' + (retryLabel || 'Reintentar') + '</button>' +
      '</div>';
  }

  function emptyBlock(emoji, title, text, href, label) {
    return '<div class="empty-state">' +
      '<span class="emoji" aria-hidden="true">' + emoji + '</span>' +
      '<h3>' + title + '</h3>' +
      '<p>' + text + '</p>' +
      (href ? '<a class="btn btn-turbo" href="' + href + '">' + label + '</a>' : '') +
      '</div>';
  }

  function pageHead(title, subtitle, extra) {
    return '<div class="page-head"><h1>' + title + '</h1>' + (subtitle ? '<p>' + subtitle + '</p>' : '') + (extra || '') + '</div>';
  }

  function queryFromHash() {
    const raw = window.location.hash.replace(/^#/, '');
    const index = raw.indexOf('?');
    if (index === -1) return { path: raw || '/', params: new URLSearchParams() };
    return { path: raw.slice(0, index), params: new URLSearchParams(raw.slice(index + 1)) };
  }

  /* --------------------------------- home --------------------------------- */

  async function viewHome() {
    const meta = await getMeta();
    const results = await Promise.all([
      Api.products({ sort: 'vendidos', limit: 8 }),
      Api.stores({ limit: 4 }),
      Api.products({ sort: 'recientes', limit: 4 })
    ]);
    const featured = results[0].products || [];
    const stores = results[1].stores || [];
    const fresh = (results[2].products || []).filter(function (product) {
      return !featured.some(function (other) { return other.id === product.id; });
    }).slice(0, 4);
    const stats = meta.stats || {};

    const heroCards = [featured[0], featured[2], fresh[1] || featured[4]].filter(Boolean);
    const artCards = ['c1', 'c2', 'c3'].map(function (klass, index) {
      const product = heroCards[index];
      if (!product) return '';
      return '<div class="hero-card ' + klass + '">' +
        '<span class="emoji" aria-hidden="true">' + esc(product.emoji) + '</span>' +
        '<div><b>' + esc(product.name) + '</b><br /><small>' + esc(UI.truncate(product.storeName, 24)) + '</small></div>' +
      '</div>';
    }).join('');

    setView(
      '<section class="hero"><div class="container hero-grid">' +
        '<div>' +
          '<span class="eyebrow">Mercado curado · ' + (stats.stores || 0) + (stats.stores === 1 ? ' rincón' : ' rincones') + '</span>' +
          '<h1>Cosas raras. <span class="mark">Bien elegidas.</span></h1>' +
          '<p class="hero-lede">Un rincón donde el estudio elige qué se vende: objetos, comida, arte y esas cosas que no sabías que necesitabas.</p>' +
          '<div class="hero-actions"><a class="btn btn-turbo" href="#/catalogo">Recorrer el catálogo ' + icon('arrowRight', 15) + '</a>' +
          '<a class="btn btn-ghost" href="#/seguimiento">Seguir un pedido</a></div>' +
          '<form class="hero-search" id="homeSearch" role="search">' + icon('search', 17) +
            '<input type="search" name="q" placeholder="Buscá una lámpara, un vinilo, un teclado…" aria-label="Buscar productos" />' +
            '<button class="btn btn-turbo btn-sm" type="submit">Buscar</button></form>' +
          '<div class="hero-stats">' +
            '<div class="hero-stat"><strong>' + (stats.stores || 0) + '</strong><span>rincones abiertos</span></div>' +
            '<div class="hero-stat"><strong>' + (stats.products || 0) + '</strong><span>productos en vidriera</span></div>' +
            '<div class="hero-stat"><strong>' + (stats.categories || 0) + '</strong><span>categorías</span></div>' +
          '</div>' +
        '</div>' +
        '<div class="hero-art" aria-hidden="true">' +
          '<div class="hero-orbit"></div>' + artCards +
          '<div class="hero-sticker">Envío gratis<br />desde<b>' + money(shippingFreeFrom()) + '</b></div>' +
        '</div>' +
      '</div></section>' +

      '<section class="section container">' +
        sectionHead('Cada cosa tiene su rincón', 'Elegí por dónde entrar. Siempre hay algo que no esperabas.', '#/catalogo', 'Ver todo') +
        categoryTiles(meta.catalogCategories || meta.categories || []) +
      '</section>' +

      (!featured.length && !stores.length && !fresh.length ? '<section class="section container">' +
        emptyBlock('⚡', 'La vidriera está tomando forma', 'Estamos preparando la primera tanda de rincones. Volvé en unos días o seguí un pedido si ya compraste.', '#/seguimiento', 'Seguir un pedido') + '</section>' : '') +

      (featured.length ? '<section class="section container">' +
        sectionHead('Lo que más circula', 'Lo que la gente se lleva sin pensarlo dos veces.', '#/catalogo?sort=vendidos', 'Ver más') +
        productGrid(featured, {}) + '</section>' : '') +

      (stores.length ? '<section class="section container">' +
        sectionHead('Rincones que valen la pena', 'Tiendas con nombre propio y algo para mostrar.', '#/tiendas', 'Todas las tiendas') +
        '<div class="store-grid">' + stores.map(UI.storeCard).join('') + '</div></section>' : '') +

      (fresh.length ? '<section class="section container">' +
        sectionHead('Recién colgados', 'Lo último que entró a la vidriera.', '#/catalogo', 'Ver catálogo') +
        productGrid(fresh, {}) + '</section>' : '') +

      '<section class="section container" id="pasos">' +
        sectionHead('Comprar acá, en tres pasos', 'Sin cuenta, con pago online o coordinado, y sin letra chica.') +
        '<div class="steps">' +
          '<article class="step"><div class="num">01</div><h3>Elegí tu rincón</h3><p>Entrá a una tienda, mirá las fotos y sumá lo que te guste al carrito. Podés mezclar rincones en un mismo pedido.</p></article>' +
          '<article class="step"><div class="num">02</div><h3>Confirmá el pedido</h3><p>Dejanos tus datos de entrega. Pagá online con Mercado Pago o coordiná el medio de pago con cada tienda.</p></article>' +
          '<article class="step"><div class="num">03</div><h3>Seguí el envío</h3><p>Guardá el código. Con tu correo podés ver en qué anda el pedido, sin crear cuenta.</p></article>' +
        '</div>' +
        '<p class="steps-note">' + icon('package', 14) + ' Envío gratis desde ' + money(shippingFreeFrom()) + ' por tienda. Si la compra es menor, corre por cuenta del cliente y el costo depende de la agencia despachante (Correo Uruguayo, DAC, etc.).</p>' +
        '</section>' +

      '<section class="container"><div class="cta-band">' +
        '<div><h2>¿Ya hiciste un pedido?</h2>' +
        '<p>Con el código y el correo de la compra ves el estado y los datos de entrega.</p></div>' +
        '<a class="btn btn-turbo" href="#/seguimiento">Seguir mi pedido ' + icon('arrowRight', 15) + '</a>' +
      '</div></section>'
    );

    const search = document.getElementById('homeSearch');
    if (search) {
      search.addEventListener('submit', function (event) {
        event.preventDefault();
        const value = search.querySelector('input').value.trim();
        navigate('/catalogo' + (value ? '?q=' + encodeURIComponent(value) : ''));
      });
    }
  }
  /* ------------------------------- catálogo -------------------------------- */

  function catalogHref(options) {
    const params = new URLSearchParams();
    if (options.cat) params.set('cat', options.cat);
    if (options.q) params.set('q', options.q);
    if (options.sort && options.sort !== 'recientes') params.set('sort', options.sort);
    const text = params.toString();
    return '#/catalogo' + (text ? '?' + text : '');
  }

  function catalogBar(categories, activeCat, query, sort) {
    const chips = ['Todos'].concat(categories).map(function (category) {
      const isActive = category === 'Todos' ? !activeCat : category === activeCat;
      const catValue = category === 'Todos' ? '' : category;
      return '<a class="chip' + (isActive ? ' is-active' : '') + '" href="' + catalogHref({ cat: catValue, q: query, sort: sort }) + '">' +
        esc(category) + '</a>';
    }).join('');
    return '<div class="catalog-bar">' +
      '<form class="catalog-search" id="catalogSearch" role="search">' + icon('search', 16) +
        '<input type="search" name="q" value="' + esc(query) + '" placeholder="Buscar en el rincón…" aria-label="Buscar productos" />' +
        '<button type="submit" aria-label="Buscar">' + icon('arrowRight', 15) + '</button></form>' +
      '<select class="select" id="catalogSort" aria-label="Ordenar resultados">' +
        [['recientes', 'Recién llegados'], ['vendidos', 'Los más vendidos'], ['precio-asc', 'Menor precio'], ['precio-desc', 'Mayor precio'], ['nombre', 'Nombre A-Z']].map(function (pair) {
          return '<option value="' + pair[0] + '"' + (sort === pair[0] ? ' selected' : '') + '>' + pair[1] + '</option>';
        }).join('') +
      '</select>' +
      '<span class="results-meta" id="catalogCount"></span>' +
    '</div>' +
    '<div class="chip-row" style="margin-bottom:24px">' + chips + '</div>';
  }

  async function viewCatalog(params) {
    const meta = await getMeta();
    const query = (params.get('q') || '').trim();
    const category = params.get('cat') || '';
    const sort = params.get('sort') || 'recientes';
    const title = category || (query ? 'Resultados para “' + query + '”' : 'Todo el catálogo');

    setView(
      '<div class="container">' +
        pageHead(title, category || query ? 'Los productos que coinciden con tu búsqueda.' : 'Lo que está en la vidriera ahora mismo, de todos los rincones.') +
        catalogBar(meta.catalogCategories || meta.categories || [], category, query, sort) +
        '<div id="catalogResults">' + UI.skeletonGrid(8) + '</div>' +
      '</div>'
    );

    const form = document.getElementById('catalogSearch');
    if (form) {
      form.addEventListener('submit', function (event) {
        event.preventDefault();
        const value = form.querySelector('input').value.trim();
        navigate('/catalogo' + (function () {
          const search = new URLSearchParams();
          if (category) search.set('cat', category);
          if (value) search.set('q', value);
          if (sort !== 'recientes') search.set('sort', sort);
          const text = search.toString();
          return text ? '?' + text : '';
        })());
      });
    }

    const select = document.getElementById('catalogSort');
    if (select) {
      select.addEventListener('change', function () {
        navigate(catalogHref({ cat: category, q: query, sort: select.value }));
      });
    }

    const results = document.getElementById('catalogResults');
    const countLabel = document.getElementById('catalogCount');
    let offset = 0;
    let lastCount = 0;

    async function loadMore() {
      const data = await Api.products({ search: query, category: category, sort: sort, limit: 12, offset: offset });
      const products = data.products || [];
      lastCount = products.length;
      offset += products.length;
      if (!products.length && offset === 0) {
        const filtered = Boolean(query || category);
        results.innerHTML = filtered
          ? emptyBlock('🔍', 'Ese rincón está vacío', 'No encontramos nada con esos filtros. Probá con otra palabra o mirá todo el catálogo.', '#/catalogo', 'Ver todo')
          : emptyBlock('⚡', 'La vidriera está tomando forma', 'El estudio todavía no cargó la primera tanda. Volvé en unos días o seguí un pedido si ya compraste.', '#/seguimiento', 'Seguir un pedido');
        if (countLabel) countLabel.textContent = filtered ? 'Sin resultados' : 'Todavía sin productos';
        return;
      }
      if (offset === products.length) {
        results.innerHTML = '<div class="product-grid" id="catalogGrid"></div><div class="load-more-wrap" id="loadMoreWrap"></div>';
      }
      const grid = document.getElementById('catalogGrid');
      grid.insertAdjacentHTML('beforeend', products.map(function (product) {
        state.productIndex[product.id] = product;
        return UI.productTile(product, {});
      }).join(''));
      if (countLabel) countLabel.textContent = offset + (products.length === 12 ? '+' : '') + (offset === 1 ? ' producto' : ' productos');
      const wrap = document.getElementById('loadMoreWrap');
      wrap.innerHTML = products.length === 12
        ? '<button class="btn btn-dark" type="button" id="loadMoreBtn">Ver más productos</button>'
        : '<span class="tiny muted">Eso es todo por acá.</span>';
      const button = document.getElementById('loadMoreBtn');
      if (button) {
        button.addEventListener('click', function () {
          button.disabled = true;
          button.textContent = 'Cargando…';
          loadMore().catch(function (error) {
            UI.toast(error.message, 'error');
            button.disabled = false;
            button.textContent = 'Ver más productos';
          });
        });
      }
    }

    try {
      await loadMore();
    } catch (error) {
      results.innerHTML = errorBlock(error);
    }
  }

  /* -------------------------------- tiendas -------------------------------- */

  async function viewStores(params) {
    const query = (params.get('q') || '').trim();
    setView(
      '<div class="container">' +
        pageHead('Los rincones', 'Tiendas con nombre, color y algo para mostrar. Entrá a la que te llame.') +
        '<form class="catalog-search" id="storeSearch" style="margin-bottom:24px" role="search">' + icon('search', 16) +
        '<input type="search" name="q" value="' + esc(query) + '" placeholder="Buscar una tienda…" aria-label="Buscar tiendas" />' +
        '<button type="submit" aria-label="Buscar">' + icon('arrowRight', 15) + '</button></form>' +
        '<div id="storesResults">' + UI.skeletonGrid(6) + '</div>' +
      '</div>'
    );

    const form = document.getElementById('storeSearch');
    if (form) {
      form.addEventListener('submit', function (event) {
        event.preventDefault();
        const value = form.querySelector('input').value.trim();
        navigate('/tiendas' + (value ? '?q=' + encodeURIComponent(value) : ''));
      });
    }

    const box = document.getElementById('storesResults');
    try {
      const data = await Api.stores({ search: query, limit: 60 });
      const stores = data.stores || [];
      box.innerHTML = stores.length
        ? '<div class="store-grid">' + stores.map(UI.storeCard).join('') + '</div>'
        : emptyBlock('🏚️', 'No hay rincones con ese nombre', 'Probá con otra palabra o mirá todas las tiendas disponibles.', '#/tiendas', 'Ver todas las tiendas');
    } catch (error) {
      box.innerHTML = errorBlock(error);
    }
  }
  /* -------------------------------- tienda --------------------------------- */

  async function viewStore(params, slug) {
    const data = await Api.store(decodeURIComponent(slug));
    const store = data.store;
    const products = data.products || [];
    state.currentStore = store;
    const canEdit = Boolean(state.user && state.user.isAdmin);

    setView(
      '<div class="container">' +
        '<nav class="breadcrumb"><a href="#/">Inicio</a><span>/</span><a href="#/tiendas">Tiendas</a><span>/</span><span>' + esc(store.name) + '</span></nav>' +
        '<section class="store-hero" style="--accent:' + esc(store.accent) + '">' +
          '<div class="store-hero-inner">' +
            (store.emoji ? '<span class="store-emoji" aria-hidden="true">' + esc(store.emoji) + '</span>' : '') +
            '<div style="min-width:0">' +
              '<h1>' + esc(store.name) + '</h1>' +
              '<p>' + esc(store.tagline || '') + '</p>' +
              (store.description ? '<p class="tiny" style="opacity:.72">' + esc(store.description) + '</p>' : '') +
              '<div class="store-hero-meta">' +
                '<span>' + icon('package', 14) + products.length + (products.length === 1 ? ' producto' : ' productos') + '</span>' +
                (store.createdAt ? '<span>Abierto desde ' + UI.dateShort(store.createdAt) + '</span>' : '') +
              '</div>' +
            '</div>' +
            '<div class="store-hero-actions">' +
              (canEdit
                ? '<button class="btn btn-dark btn-sm" type="button" data-action="edit-store" data-id="' + store.id + '">Editar tienda</button>' +
                  '<button class="btn btn-turbo btn-sm" type="button" data-action="new-product" data-store="' + store.id + '">Sumar producto</button>'
                : '<button class="btn btn-ghost btn-sm" type="button" data-action="share-store" data-slug="' + esc(store.slug) + '">Compartir rincón</button>') +
            '</div>' +
          '</div>' +
        '</section>' +

        '<section class="section">' +
          (products.length
            ? sectionHead('Todo lo que hay acá', products.length + (products.length === 1 ? ' producto en la vidriera.' : ' productos en la vidriera.')) + productGrid(products, {})
            : emptyBlock('📦', 'La vidriera está esperando', canEdit ? 'Cargá el primer producto de esta tienda.' : 'Este rincón todavía no tiene productos. Volvé en un rato.', canEdit ? '' : '#/catalogo', 'Seguir mirando')) +
        '</section>' +
      '</div>'
    );

    const share = document.querySelector('[data-action="share-store"]');
    if (share) {
      share.addEventListener('click', function () {
        const url = window.location.origin + window.location.pathname + '#/tienda/' + store.slug;
        copyText(url).then(function () { UI.toast('Link del rincón copiado.', 'success'); });
      });
    }
  }

  /* ------------------------------- reseñas --------------------------------- */

  const MAX_REVIEW_PHOTOS = 4;
  const REVIEW_STAR_LABELS = { 1: 'Malo', 2: 'Meh', 3: 'Bien', 4: 'Muy bueno', 5: 'Increíble' };

  function reviewStars(rating, size) {
    const value = Math.max(0, Math.min(5, Number(rating) || 0));
    const filled = Math.round(value);
    let stars = '';
    for (let i = 1; i <= 5; i += 1) {
      stars += '<span class="review-star' + (i <= filled ? ' is-on' : '') + '">' + icon('star', size || 14) + '</span>';
    }
    return '<span class="review-stars" role="img" aria-label="' + value.toFixed(1) + ' de 5 estrellas">' + stars + '</span>';
  }

  function reviewSummaryFor(product, reviews, summary) {
    if (summary) return summary;
    const counts = { 5: 0, 4: 0, 3: 0, 2: 0, 1: 0 };
    let total = 0;
    (reviews || []).forEach(function (review) {
      const score = Math.round(Number(review.rating) || 0);
      if (score < 1 || score > 5) return;
      counts[score] += 1;
      total += score;
    });
    return {
      count: (reviews || []).length,
      average: reviews && reviews.length ? Math.round((total / reviews.length) * 10) / 10 : 0,
      breakdown: counts
    };
  }

  function reviewBreakdownHtml(summary) {
    const total = Number(summary.count) || 0;
    const breakdown = summary.breakdown || {};
    return [5, 4, 3, 2, 1].map(function (score) {
      const count = Number(breakdown[score] || 0);
      const percent = total ? Math.round((count / total) * 100) : 0;
      return '<div class="review-bar-row">' +
        '<span>' + score + ' ' + icon('star', 11) + '</span>' +
        '<span class="review-bar"><i style="width:' + percent + '%"></i></span>' +
        '<small>' + count + '</small>' +
      '</div>';
    }).join('');
  }

  function reviewCardHtml(review) {
    const author = String(review.author || 'Cliente').trim();
    const initial = author.charAt(0).toUpperCase() || '?';
    const photos = Array.isArray(review.photos) ? review.photos : [];
    const date = UI.dateLong(review.createdAt);
    return '<article class="review">' +
      '<div class="review-head">' +
        '<div class="review-author">' +
          '<span class="review-avatar" aria-hidden="true">' + esc(initial) + '</span>' +
          '<div><b>' + esc(author) + '</b>' + (date ? '<small>' + esc(date) + '</small>' : '') + '</div>' +
        '</div>' +
        reviewStars(review.rating, 13) +
      '</div>' +
      (review.comment ? '<p class="review-comment">' + esc(review.comment) + '</p>' : '') +
      (photos.length ? '<div class="review-photos">' + photos.map(function (src, index) {
        const alt = 'Foto ' + (index + 1) + ' de la reseña de ' + author;
        return '<button class="review-photo" type="button" data-review-photo="' + esc(src) + '" data-review-photo-alt="' + esc(alt) + '" aria-label="Ampliar ' + esc(alt) + '">' +
          '<img src="' + esc(src) + '" alt="' + esc(alt) + '" loading="lazy" />' +
        '</button>';
      }).join('') + '</div>' : '') +
    '</article>';
  }

  function reviewsSectionHtml(product, reviews, rawSummary) {
    const summary = reviewSummaryFor(product, reviews, rawSummary);
    const count = Number(summary.count) || 0;
    const average = Number(summary.average) || 0;
    const preview = (reviews || []).slice(0, 4);
    return '<section class="section reviews-section" id="resenas">' +
      '<div class="reviews-title-row">' +
        '<div>' +
          '<span class="reviews-kicker">' + icon('star', 13) + ' Opiniones del rincón</span>' +
          '<h2>Reseñas <span class="reviews-total">' + count + '</span></h2>' +
          '<p>Fotos y palabras de quienes ya recibieron su pedido.</p>' +
        '</div>' +
        '<button class="btn btn-turbo" type="button" data-review-write>' + icon('star', 15) + ' Escribir reseña</button>' +
      '</div>' +
      (count ? '<div class="reviews-overview">' +
        '<div class="reviews-score">' +
          '<strong>' + average.toFixed(1) + '</strong>' +
          reviewStars(average, 17) +
          '<span>' + count + (count === 1 ? ' reseña' : ' reseñas') + '</span>' +
        '</div>' +
        '<div class="reviews-breakdown">' + reviewBreakdownHtml(summary) + '</div>' +
      '</div>' : '') +
      (preview.length
        ? '<div class="review-list">' + preview.map(reviewCardHtml).join('') + '</div>'
        : '<div class="reviews-empty">' +
            '<span class="reviews-empty-icon">' + icon('star', 26) + '</span>' +
            '<div><b>Todavía no hay reseñas.</b><p>Si ya tenés este producto, contá cómo te fue y sumá una foto.</p></div>' +
            '<button class="btn btn-ghost btn-sm" type="button" data-review-write>Ser el primero</button>' +
          '</div>') +
      (count > preview.length
        ? '<div class="reviews-more"><button class="btn btn-ghost" type="button" data-review-all>Ver más reseñas ' + icon('arrowRight', 15) + '</button></div>'
        : '') +
    '</section>';
  }

  function reviewFormHtml(product) {
    const name = state.user && state.user.username ? String(state.user.username) : '';
    return '<form id="reviewForm" class="review-form" novalidate>' +
      '<div class="review-form-product">' +
        (product.imageUrl
          ? '<img src="' + esc(product.imageUrl) + '" alt="" />'
          : '<span class="review-form-emoji" aria-hidden="true">' + esc(product.emoji || '📦') + '</span>') +
        '<div><b>' + esc(product.name) + '</b><small>' + esc(product.storeName || 'Rincón Turbopoder') + '</small></div>' +
      '</div>' +
      '<div class="field review-rating-field">' +
        '<span>Tu puntuación</span>' +
        '<div class="review-star-input" role="group" aria-label="Puntuación de 1 a 5 estrellas">' +
          [1, 2, 3, 4, 5].map(function (score) {
            return '<button class="review-star-btn" type="button" data-review-star="' + score + '" aria-label="' + score + ' de 5 estrellas" aria-pressed="false">' + icon('star', 28) + '</button>';
          }).join('') +
        '</div>' +
        '<small id="reviewRatingHint">Tocá una estrella para puntuar.</small>' +
      '</div>' +
      '<div class="form-grid">' +
        '<label class="field full"><span>Tu nombre</span>' +
          '<input class="input" type="text" name="author" maxlength="60" minlength="2" required value="' + esc(name) + '" placeholder="Ej: Ana" autocomplete="name" />' +
        '</label>' +
        '<label class="field full"><span>Tu reseña</span>' +
          '<textarea class="textarea" name="comment" maxlength="1200" minlength="4" required placeholder="¿Cómo llegó? ¿Es como en las fotos? Contá lo que te gustó o lo que no."></textarea>' +
        '</label>' +
      '</div>' +
      '<div class="field review-photo-field">' +
        '<span>Fotos <em>(opcional, hasta 4)</em></span>' +
        '<div class="review-photo-picker">' +
          '<label class="file-drop compact review-photo-add">' + icon('image', 16) + '<span>Sumar fotos</span>' +
            '<input type="file" id="reviewPhotoInput" accept="image/jpeg,image/png,image/webp" multiple />' +
          '</label>' +
          '<span class="review-photo-count" id="reviewPhotoCount">0/4</span>' +
        '</div>' +
        '<div class="review-photo-preview" id="reviewPhotoPreview"></div>' +
        '<p class="review-form-note">Se publican junto a tu reseña. Subí fotos claras del producto.</p>' +
      '</div>' +
      '<div class="modal-foot">' +
        '<button class="btn btn-ghost" type="button" data-modal-close>Cancelar</button>' +
        '<button class="btn btn-turbo" type="submit" id="reviewSubmit">' + icon('star', 15) + ' Publicar reseña</button>' +
      '</div>' +
    '</form>';
  }

  function compressReviewPhoto(file) {
    return new Promise(function (resolve) {
      if (!/^image\//i.test(file.type || '') || /gif/i.test(file.type || '')) { resolve(file); return; }
      const url = URL.createObjectURL(file);
      const image = new Image();
      image.onload = function () {
        const maxSide = 1600;
        const scale = Math.min(1, maxSide / Math.max(image.width, image.height));
        if (scale >= 1 && file.size <= 2.5 * 1024 * 1024) {
          URL.revokeObjectURL(url);
          resolve(file);
          return;
        }
        const canvas = document.createElement('canvas');
        canvas.width = Math.max(1, Math.round(image.width * scale));
        canvas.height = Math.max(1, Math.round(image.height * scale));
        canvas.getContext('2d').drawImage(image, 0, 0, canvas.width, canvas.height);
        canvas.toBlob(function (blob) {
          URL.revokeObjectURL(url);
          if (!blob) { resolve(file); return; }
          const name = String(file.name || 'foto').replace(/\.[^.]+$/, '') + '.jpg';
          resolve(new File([blob], name, { type: 'image/jpeg', lastModified: Date.now() }));
        }, 'image/jpeg', 0.86);
      };
      image.onerror = function () { URL.revokeObjectURL(url); resolve(file); };
      image.src = url;
    });
  }

  function openReviewModal(product) {
    if (!product || !product.id) return;
    let rating = 0;
    let pendingPhotos = [];
    const dialog = UI.modal(reviewFormHtml(product), {
      title: 'Escribir una reseña',
      subtitle: 'Tu experiencia ayuda a que otros elijan mejor.',
      label: 'Escribir una reseña'
    });
    const form = document.getElementById('reviewForm');
    if (!form) return;
    const stars = Array.prototype.slice.call(form.querySelectorAll('[data-review-star]'));
    const hint = document.getElementById('reviewRatingHint');
    const input = document.getElementById('reviewPhotoInput');
    const preview = document.getElementById('reviewPhotoPreview');
    const counter = document.getElementById('reviewPhotoCount');
    const addLabel = form.querySelector('.review-photo-add');

    function paintRating() {
      stars.forEach(function (button) {
        const score = Number(button.getAttribute('data-review-star'));
        button.classList.toggle('is-on', score <= rating);
        button.setAttribute('aria-pressed', score <= rating ? 'true' : 'false');
      });
      if (hint) hint.textContent = rating
        ? rating + ' de 5 · ' + REVIEW_STAR_LABELS[rating]
        : 'Tocá una estrella para puntuar.';
    }

    stars.forEach(function (button) {
      button.addEventListener('click', function () {
        rating = Number(button.getAttribute('data-review-star'));
        paintRating();
      });
    });

    function renderPhotos() {
      if (counter) counter.textContent = pendingPhotos.length + '/' + MAX_REVIEW_PHOTOS;
      if (addLabel) addLabel.classList.toggle('is-disabled', pendingPhotos.length >= MAX_REVIEW_PHOTOS);
      if (!preview) return;
      preview.innerHTML = pendingPhotos.map(function (photo, index) {
        return '<figure class="review-photo-item">' +
          '<img src="' + photo.url + '" alt="Foto ' + (index + 1) + ' para la reseña" />' +
          '<button type="button" data-review-photo-remove="' + index + '" aria-label="Quitar foto ' + (index + 1) + '">' + icon('close', 13) + '</button>' +
        '</figure>';
      }).join('');
      preview.querySelectorAll('[data-review-photo-remove]').forEach(function (button) {
        button.addEventListener('click', function () {
          const index = Number(button.getAttribute('data-review-photo-remove'));
          const photo = pendingPhotos[index];
          if (photo) URL.revokeObjectURL(photo.url);
          pendingPhotos.splice(index, 1);
          renderPhotos();
        });
      });
    }

    if (input) {
      input.addEventListener('change', function () {
        const files = Array.prototype.slice.call(input.files || []);
        input.value = '';
        const room = MAX_REVIEW_PHOTOS - pendingPhotos.length;
        const accepted = files.filter(function (file) { return /^image\//i.test(file.type || ''); }).slice(0, Math.max(0, room));
        if (files.length > accepted.length) {
          UI.toast(pendingPhotos.length >= MAX_REVIEW_PHOTOS ? 'Podés sumar hasta 4 fotos.' : 'Algunas fotos no eran JPG, PNG o WebP.', 'info');
        }
        if (!accepted.length) return;
        if (addLabel) addLabel.classList.add('is-busy');
        Promise.all(accepted.map(compressReviewPhoto)).then(function (prepared) {
          prepared.forEach(function (file) {
            pendingPhotos.push({ file: file, url: URL.createObjectURL(file) });
          });
          if (addLabel) addLabel.classList.remove('is-busy');
          renderPhotos();
        });
      });
    }

    form.addEventListener('submit', function (event) {
      event.preventDefault();
      if (!rating) {
        UI.toast('Elegí una puntuación de 1 a 5 estrellas.', 'info');
        if (stars[0]) stars[0].focus();
        return;
      }
      if (!form.reportValidity()) return;
      const submit = document.getElementById('reviewSubmit');
      const author = String(form.elements.author.value || '').trim();
      const comment = String(form.elements.comment.value || '').trim();
      const data = new FormData();
      data.append('rating', String(rating));
      data.append('author', author);
      data.append('comment', comment);
      pendingPhotos.forEach(function (photo) { data.append('photos', photo.file, photo.file.name); });
      if (submit) {
        submit.disabled = true;
        submit.textContent = 'Publicando…';
      }
      Api.createReview(product.id, data).then(function () {
        pendingPhotos.forEach(function (photo) { URL.revokeObjectURL(photo.url); });
        dialog.close();
        UI.toast('¡Gracias! Tu reseña ya está publicada.', 'success');
        return renderRoute().then(function () {
          const section = document.getElementById('resenas');
          if (section) section.scrollIntoView({ behavior: 'smooth', block: 'start' });
        });
      }).catch(function (error) {
        UI.toast(error.message || 'No pudimos publicar la reseña.', 'error');
        if (submit) {
          submit.disabled = false;
          submit.innerHTML = icon('star', 15) + ' Publicar reseña';
        }
      });
    });
  }

  function openAllReviews(productId) {
    const dialog = UI.modal(
      '<div class="all-reviews">' +
        '<div class="review-list" id="allReviewsList"><div class="reviews-loading">' + icon('clock', 16) + ' Cargando reseñas…</div></div>' +
      '</div>',
      { title: 'Todas las reseñas', subtitle: 'Lo que la gente contó de este producto.', label: 'Todas las reseñas', size: 'wide' }
    );
    const box = document.getElementById('allReviewsList');
    Api.reviews(productId, { limit: 50 }).then(function (data) {
      if (!box) return;
      const reviews = data.reviews || [];
      box.innerHTML = reviews.length
        ? reviews.map(reviewCardHtml).join('')
        : '<div class="reviews-loading">Todavía no hay reseñas.</div>';
    }).catch(function (error) {
      if (box) box.innerHTML = '<div class="reviews-loading">' + esc(error.message) + '</div>';
    });
    return dialog;
  }

  function openReviewPhoto(src, alt) {
    if (!src) return;
    UI.modal(
      '<figure class="review-lightbox">' +
        '<img src="' + esc(src) + '" alt="' + esc(alt || 'Foto de la reseña') + '" />' +
        '<figcaption>' + esc(alt || 'Foto de la reseña') + '</figcaption>' +
      '</figure>',
      { title: 'Foto de la reseña', label: 'Foto de la reseña', size: 'wide' }
    );
  }

  /* ------------------------------- producto -------------------------------- */

  async function viewProduct(params, id) {
    const data = await Api.product(id);
    const product = data.product;
    const related = data.related || [];
    const reviews = data.reviews || [];
    const reviewSummary = data.reviewSummary || null;
    state.reviewProduct = product;
    const images = (product.images && product.images.length ? product.images : (product.imageUrl ? [product.imageUrl] : [])).slice(0, 12);
    const videos = (product.videoUrls || []).slice(0, 2);
    const sizes = product.sizes || [];
    const colors = product.colors || [];
    const attributes = product.attributes || [];
    const out = Number(product.stock) <= 0;
    const low = product.stock > 0 && product.stock <= 5;
    const stockClass = out ? 'out' : (low ? 'low' : '');
    const stockText = out ? 'Sin stock por ahora' : (low ? 'Quedan ' + product.stock + ' unidades' : product.stock + ' disponibles');
    state.productIndex[product.id] = product;

    const galleryItems = images.map(function (src) { return { type: 'image', src: src }; })
      .concat(videos.map(function (src) { return { type: 'video', src: src }; }));
    let stage = '<span class="tile-emoji" aria-hidden="true">' + esc(product.emoji) + '</span>';
    if (images.length) {
      stage = '<img id="galleryMain" src="' + esc(images[0]) + '" alt="' + esc(product.name) + '" />' +
        '<video id="galleryVideo" class="gallery-video" controls playsinline preload="metadata" poster="' + esc(images[0]) + '" hidden></video>';
    } else if (videos.length) {
      stage = '<video id="galleryVideo" class="gallery-video" controls playsinline preload="metadata" src="' + esc(videos[0]) + '"></video>' +
        '<img id="galleryMain" alt="' + esc(product.name) + '" hidden />';
    }
    const media = stage +
      (galleryItems.length > 1 ? '<div class="gallery-thumbs">' + galleryItems.map(function (item, index) {
        if (item.type === 'video') {
          const poster = images[0] || '';
          return '<button type="button" class="gallery-thumb gallery-thumb-video" data-gallery-type="video" data-gallery-src="' + esc(item.src) + '" aria-label="Ver video">' +
            (poster ? '<img src="' + esc(poster) + '" alt="" />' : '<span class="gallery-thumb-empty"></span>') +
            '<span class="gallery-thumb-play">' + icon('play', 18) + '</span></button>';
        }
        return '<button type="button" class="gallery-thumb' + (index === 0 ? ' is-active' : '') + '" data-gallery-type="image" data-gallery-src="' + esc(item.src) + '" aria-label="Ver foto ' + (index + 1) + '"><img src="' + esc(item.src) + '" alt="" /></button>';
      }).join('') + '</div>' : '');

    const specs = [];
    if (product.condition) specs.push({ label: 'Condición', value: product.condition });
    if (product.brand) specs.push({ label: 'Marca', value: product.brand });
    if (product.measurements) specs.push({ label: 'Medidas', value: product.measurements });
    attributes.forEach(function (item) {
      if (item && item.label && item.value) specs.push({ label: item.label, value: item.value });
    });
    const specsHtml = specs.length
      ? '<dl class="product-specs">' + specs.map(function (spec) {
          return '<div><dt>' + esc(spec.label) + '</dt><dd>' + esc(spec.value) + '</dd></div>';
        }).join('') + '</dl>'
      : '';

    const ratingInline = product.reviewCount
      ? '<button class="product-rating-link" type="button" data-review-jump>' +
          reviewStars(product.rating, 14) +
          '<b>' + Number(product.rating).toFixed(1) + '</b>' +
          '<span>· ' + product.reviewCount + (product.reviewCount === 1 ? ' reseña' : ' reseñas') + '</span>' +
        '</button>'
      : '<button class="product-rating-link is-empty" type="button" data-review-write>' +
          icon('star', 14) + ' Sé el primero en dejar una reseña</button>';

    const sizeBlock = sizes.length
      ? '<div class="variant-block">' +
          '<div class="variant-head"><span class="variant-label">Talle</span><span class="variant-value" id="sizeValue">Elegí tu talle</span></div>' +
          '<div class="variant-options" role="group" aria-label="Talle">' + sizes.map(function (size) {
            return '<button class="variant-chip" type="button" data-size="' + esc(size) + '" aria-pressed="false">' + esc(size) + '</button>';
          }).join('') + '</div>' +
        '</div>'
      : '';
    const colorBlock = colors.length
      ? '<div class="variant-block">' +
          '<div class="variant-head"><span class="variant-label">Color</span><span class="variant-value" id="colorValue">Elegí tu color</span></div>' +
          '<div class="variant-options" role="group" aria-label="Color">' + colors.map(function (color) {
            const swatch = colorSwatch(color);
            return '<button class="variant-chip variant-color" type="button" data-color="' + esc(color) + '" aria-pressed="false">' +
              '<span class="color-dot" style="--swatch:' + esc(swatch || 'transparent') + '"></span>' + esc(color) + '</button>';
          }).join('') + '</div>' +
        '</div>'
      : '';

    setView(
      '<div class="container">' +
        '<nav class="breadcrumb"><a href="#/catalogo">Catálogo</a><span>/</span><a href="#/tienda/' + esc(product.storeSlug) + '">' + esc(product.storeName) + '</a></nav>' +
        '<div class="product-layout">' +
          '<div class="product-hero-media' + (galleryItems.length > 1 ? ' has-gallery' : '') + '" style="--glow:' + esc(product.storeAccent) + '">' +
            media +
          '</div>' +
          '<div class="product-info">' +
            '<a class="store-chip" href="#/tienda/' + esc(product.storeSlug) + '" style="--accent:' + esc(product.storeAccent) + '">' +
              (product.storeEmoji ? '<span class="store-emoji" aria-hidden="true">' + esc(product.storeEmoji) + '</span>' : '') +
              '<span>' + esc(product.storeName) + '<br /><small class="muted">' + esc(product.storeTagline || 'Rincón independiente') + '</small></span>' +
            '</a>' +
            '<div class="product-title-row"><h1>' + esc(product.name) + '</h1>' +
              (product.condition ? '<span class="condition-pill">' + esc(product.condition) + '</span>' : '') + '</div>' +
            ratingInline +
            '<div class="row"><span class="tiny muted">' + product.sales + (product.sales === 1 ? ' vendido' : ' vendidos') + '</span>' +
              (product.brand ? '<span class="tiny muted">Marca: <b>' + esc(product.brand) + '</b></span>' : '') + '</div>' +
            '<div class="product-price-row"><span class="price">' + money(product.price) + '</span>' +
              '<span class="stock-pill ' + stockClass + '">' + esc(stockText) + '</span></div>' +
            '<p class="product-desc">' + (product.description ? esc(product.description) : 'Todavía no hay una descripción para este producto.') + '</p>' +
            sizeBlock + colorBlock +
            specsHtml +
            '<div class="buy-row">' +
              '<div class="stepper"><button type="button" data-qty-minus aria-label="Restar">−</button><span id="detailQty">1</span><button type="button" data-qty-plus aria-label="Sumar">+</button></div>' +
              '<button class="btn btn-turbo" type="button" id="detailAdd"' + (out ? ' disabled' : '') + '>' + icon('cart', 16) + ' Agregar al carrito</button>' +
              '<button class="btn btn-ghost" type="button" id="detailBuy"' + (out ? ' disabled' : '') + '>Comprar ya</button>' +
            '</div>' +
            '<button class="btn btn-ghost product-ask" type="button" id="detailAsk">' + icon('chat', 16) + ' Preguntar por este producto</button>' +
            '<p class="shipping-note">' + icon('package', 15) + ' Envío gratis desde ' + money(shippingFreeFrom()) + ' por tienda. Si la compra es menor, corre por cuenta del cliente y el costo depende de la agencia despachante (Correo Uruguayo, DAC, etc.).</p>' +
            '<div class="row" style="border-top:1px solid var(--line);padding-top:16px">' +
              '<span class="tiny muted">Categoría: <a href="#/catalogo?cat=' + encodeURIComponent(product.category) + '" style="color:var(--turbo)">' + esc(product.category) + '</a></span>' +
              '<span class="spacer"></span>' +
              '<span class="tiny muted">Publicado ' + UI.dateShort(product.createdAt) + '</span>' +
            '</div>' +
          '</div>' +
        '</div>' +

        reviewsSectionHtml(product, reviews, reviewSummary) +

        (related.length ? '<section class="section">' + sectionHead('Del mismo rincón', 'Otros productos de ' + esc(product.storeName) + '.') + productGrid(related, {}) + '</section>' : '') +
      '</div>'
    );

    let qty = 1;
    let selectedSize = '';
    let selectedColor = '';
    const qtyLabel = document.getElementById('detailQty');
    const minus = document.querySelector('[data-qty-minus]');
    const plus = document.querySelector('[data-qty-plus]');
    function paintQty() { if (qtyLabel) qtyLabel.textContent = String(qty); }
    if (minus) minus.addEventListener('click', function () { qty = Math.max(1, qty - 1); paintQty(); });
    if (plus) plus.addEventListener('click', function () { qty = Math.min(Math.max(1, product.stock), 20, qty + 1); paintQty(); });

    document.querySelectorAll('[data-size]').forEach(function (button) {
      button.addEventListener('click', function () {
        selectedSize = button.getAttribute('data-size');
        document.querySelectorAll('[data-size]').forEach(function (other) {
          const active = other === button;
          other.classList.toggle('is-active', active);
          other.setAttribute('aria-pressed', active ? 'true' : 'false');
        });
        const value = document.getElementById('sizeValue');
        if (value) value.textContent = selectedSize;
      });
    });
    document.querySelectorAll('[data-color]').forEach(function (button) {
      button.addEventListener('click', function () {
        selectedColor = button.getAttribute('data-color');
        document.querySelectorAll('[data-color]').forEach(function (other) {
          const active = other === button;
          other.classList.toggle('is-active', active);
          other.setAttribute('aria-pressed', active ? 'true' : 'false');
        });
        const value = document.getElementById('colorValue');
        if (value) value.textContent = selectedColor;
      });
    });

    function requireVariants() {
      if (sizes.length && !selectedSize) {
        UI.toast('Elegí un talle para continuar.', 'info');
        const first = document.querySelector('[data-size]');
        if (first) first.focus();
        return false;
      }
      if (colors.length && !selectedColor) {
        UI.toast('Elegí un color para continuar.', 'info');
        const first = document.querySelector('[data-color]');
        if (first) first.focus();
        return false;
      }
      return true;
    }

    const addBtn = document.getElementById('detailAdd');
    if (addBtn && !out) addBtn.addEventListener('click', function () {
      if (!requireVariants()) return;
      addToCart(product, qty, { size: selectedSize, color: selectedColor });
    });
    const buyBtn = document.getElementById('detailBuy');
    if (buyBtn && !out) buyBtn.addEventListener('click', function () {
      if (!requireVariants()) return;
      if (addToCart(product, qty, { size: selectedSize, color: selectedColor, open: false })) navigate('/carrito');
    });

    const askBtn = document.getElementById('detailAsk');
    if (askBtn) askBtn.addEventListener('click', function () {
      if (!window.TPChat) { UI.toast('El chat está cargando. Probá de nuevo en un segundo.', 'info'); return; }
      window.TPChat.askAboutProduct({
        id: product.id,
        name: product.name,
        price: product.price,
        imageUrl: images[0] || product.imageUrl || '',
        emoji: product.emoji,
        storeName: product.storeName
      });
    });

    const galleryMain = document.getElementById('galleryMain');
    const galleryVideo = document.getElementById('galleryVideo');
    const thumbs = document.querySelectorAll('[data-gallery-src]');
    thumbs.forEach(function (thumb) {
      thumb.addEventListener('click', function () {
        const type = thumb.getAttribute('data-gallery-type');
        const src = thumb.getAttribute('data-gallery-src');
        thumbs.forEach(function (other) { other.classList.toggle('is-active', other === thumb); });
        if (type === 'video') {
          if (galleryMain) galleryMain.hidden = true;
          if (galleryVideo) {
            if (galleryVideo.getAttribute('src') !== src) galleryVideo.src = src;
            galleryVideo.hidden = false;
            galleryVideo.play().catch(function () {});
          }
          return;
        }
        if (galleryVideo) {
          galleryVideo.pause();
          galleryVideo.hidden = true;
        }
        if (galleryMain) {
          galleryMain.src = src;
          galleryMain.hidden = false;
        }
      });
    });
  }
  /* -------------------------------- carrito -------------------------------- */

  async function viewCart() {
    await getMeta().catch(function () {});
    if (!state.cart.length) {
      setView('<div class="container">' + pageHead('El carrito', 'Todavía no elegiste nada. Cuando encuentres algo, guardalo acá.') +
        emptyBlock('🛒', 'Carrito vacío', 'Cuando algo te guste, sumalo y volvé. Guardamos todo acá.', '#/catalogo', 'Ir al catálogo') + '</div>');
      return;
    }

    const totals = cartTotals();
    const savedEmail = Api.lastEmail();
    const draft = state.checkoutDraft || {};
    const count = cartCount();
    const shippingLines = totals.groups.map(function (group) {
      return '<div class="summary-row"><span>' + esc(group.storeName) + (group.freeShipping ? '' : ' <span class="tiny muted">(según agencia)</span>') + '</span><strong class="' + (group.freeShipping ? 'free-text' : '') + '">' + (group.freeShipping ? 'Gratis' : 'A cargo del cliente') + '</strong></div>';
    }).join('');
    const miniItems = state.cart.map(function (item) {
      return '<div class="checkout-mini">' +
        '<span class="checkout-mini-thumb" style="--glow:' + esc(item.storeAccent) + '">' +
          (item.imageUrl ? '<img src="' + esc(item.imageUrl) + '" alt="" />' : esc(item.emoji)) +
        '</span>' +
        '<span class="checkout-mini-copy"><b>' + esc(item.name) + '</b><small>' + item.qty + ' × ' + esc(item.storeName) + (itemVariant(item) ? ' · ' + esc(itemVariant(item)) : '') + '</small></span>' +
        '<strong>' + money(item.price * item.qty) + '</strong>' +
      '</div>';
    }).join('');

    setView(
      '<div class="container checkout-page">' +
        '<div class="checkout-head">' +
          pageHead('Finalizar compra', count + (count === 1 ? ' producto listo para coordinar.' : ' productos listos para coordinar.')) +
          '<button class="btn btn-ghost btn-sm" type="button" data-action="open-cart">Editar carrito</button>' +
        '</div>' +
        '<div class="checkout-layout">' +
          '<form id="checkoutForm" class="checkout-card" novalidate>' +
            '<div class="checkout-section-head"><span class="checkout-step">01</span><div><h2>Datos de entrega</h2><p>Contanos quién recibe y a dónde va el pedido.</p></div></div>' +
            '<div class="form-grid">' +
              '<label class="field"><span>Nombre y apellido</span><input class="input" name="buyerName" required minlength="2" value="' + esc(draft.buyerName || '') + '" placeholder="Quién recibe" /></label>' +
              '<label class="field"><span>Correo</span><input class="input" name="buyerEmail" type="email" required value="' + esc(draft.buyerEmail || savedEmail || '') + '" placeholder="vos@correo.com" /></label>' +
              '<label class="field"><span>Teléfono</span><input class="input" name="buyerPhone" value="' + esc(draft.buyerPhone || '') + '" placeholder="Opcional, para coordinar" /></label>' +
              '<label class="field"><span>Dirección</span><input class="input" name="address" required minlength="5" value="' + esc(draft.address || '') + '" placeholder="Calle, número, piso" /></label>' +
              '<label class="field full"><span>Nota para la tienda</span><textarea class="textarea" name="note" maxlength="500" placeholder="Horarios, referencias, algún detalle">' + esc(draft.note || '') + '</textarea></label>' +
            '</div>' +
            '<div class="checkout-section-head checkout-pay-head"><span class="checkout-step">02</span><div><h2>Pago</h2><p>Elegí cómo pagar los productos. El envío se paga aparte, en destino.</p></div></div>' +
            '<div class="pay-methods" id="payMethods">' +
              '<label class="pay-method' + (draft.paymentMethod === 'coordinar' ? '' : ' is-active') + '" data-pay-method="mercadopago">' +
                '<input type="radio" name="paymentMethod" value="mercadopago"' + (draft.paymentMethod === 'coordinar' ? '' : ' checked') + ' />' +
                '<span class="pay-method-icon pay-mp">MP</span>' +
                '<span class="pay-method-copy"><b>Mercado Pago</b><small>Tarjeta, débito o saldo en cuenta. Pago protegido.</small></span>' +
                '<span class="pay-method-tag">Online</span>' +
              '</label>' +
              '<label class="pay-method' + (draft.paymentMethod === 'coordinar' ? ' is-active' : '') + '" data-pay-method="coordinar">' +
                '<input type="radio" name="paymentMethod" value="coordinar"' + (draft.paymentMethod === 'coordinar' ? ' checked' : '') + ' />' +
                '<span class="pay-method-icon">🤝</span>' +
                '<span class="pay-method-copy"><b>Coordinar con la tienda</b><small>Pagás al recibir o por el medio que acuerden.</small></span>' +
              '</label>' +
            '</div>' +
            '<p class="pay-note" id="payNote">Mercado Pago cobra solo los productos. El envío, si corresponde, se paga en destino.</p>' +
            '<div class="checkout-callout">' +
              '<span class="checkout-callout-icon">' + icon('package', 18) + '</span>' +
              '<div>' +
                '<p><b>Envío gratis desde ' + money(shippingFreeFrom()) + ' por tienda.</b><br />Si la compra es menor, corre por cuenta del cliente y el costo depende de la agencia despachante (Correo Uruguayo, DAC, etc.).</p>' +
                '<details class="shipping-policy">' +
                  '<summary>¿Quién paga el envío?</summary>' +
                  '<div class="shipping-policy-body">' +
                    '<p>El envío no tiene un monto fijo: lo determina la agencia que despacha (Correo Uruguayo, DAC u otra).</p>' +
                    '<p>Si tu compra en esa tienda llega a ' + money(shippingFreeFrom()) + ', el envío es gratis y lo absorbe la tienda.</p>' +
                    '<p>Si la compra es menor, el envío corre por cuenta del cliente. El costo depende de la agencia y del destino.</p>' +
                    '<p>El envío se paga en destino, al recibir el pedido: no se suma al pago de los productos. El costo depende de la agencia (Correo Uruguayo, DAC, etc.).</p>' +
                    '<p>La tienda despacha sin adelantar el costo del envío.</p>' +
                  '</div>' +
                '</details>' +
              '</div>' +
            '</div>' +
            '<p class="tiny muted mt-16">Con Mercado Pago pagás online los productos; el envío, si corresponde, se paga en destino. Si elegís coordinar, arreglás el pago directo con cada tienda.</p>' +
          '</form>' +
          '<aside class="checkout-aside">' +
            '<div class="checkout-aside-head"><h2>Tu pedido</h2><button type="button" data-action="open-cart">Editar</button></div>' +
            '<div class="checkout-mini-list">' + miniItems + '</div>' +
            '<div class="checkout-summary">' +
              '<div class="summary-row"><span>Productos</span><strong>' + money(totals.subtotal) + '</strong></div>' +
              shippingLines +
              '<p class="checkout-ship-note">Envío gratis desde ' + money(shippingFreeFrom()) + ' por tienda. Si la compra es menor, corre por cuenta del cliente según la agencia.</p>' +
            '</div>' +
            '<div class="summary-total"><span>Total productos</span><span>' + money(totals.total) + '</span></div>' +
            '<p class="tiny muted mt-8">' + (totals.hasShippingCost ? 'El envío se paga aparte, en destino.' : 'Envío gratis: lo absorbe la tienda.') + '</p>' +
            '<button class="btn btn-turbo btn-block mt-16" type="submit" form="checkoutForm" id="checkoutBtn">' + (draft.paymentMethod === 'coordinar' ? 'Confirmar pedido' : 'Pagar con Mercado Pago') + '</button>' +
            '<p class="tiny muted mt-8">Pagá online con Mercado Pago o coordiná con cada rincón.</p>' +
          '</aside>' +
        '</div>' +
      '</div>'
    );

    const form = document.getElementById('checkoutForm');
    const button = document.getElementById('checkoutBtn');
    if (!form || !button) return;

    function selectedPaymentMethod() {
      const input = form.querySelector('input[name="paymentMethod"]:checked');
      return input ? input.value : 'mercadopago';
    }

    function syncPaymentUi() {
      const method = selectedPaymentMethod();
      form.querySelectorAll('.pay-method').forEach(function (label) {
        label.classList.toggle('is-active', label.getAttribute('data-pay-method') === method);
      });
      const note = document.getElementById('payNote');
      if (note) {
        note.textContent = method === 'mercadopago'
          ? 'Mercado Pago cobra solo los productos. El envío, si corresponde, se paga en destino.'
          : 'Coordinás el pago de los productos con cada tienda. El envío, si corresponde, se paga en destino.';
      }
      if (!button.disabled) button.textContent = method === 'mercadopago' ? 'Pagar con Mercado Pago' : 'Confirmar pedido';
    }

    form.addEventListener('input', function () {
      state.checkoutDraft = UI.formDataToObject(form);
    });
    form.addEventListener('change', function () {
      state.checkoutDraft = UI.formDataToObject(form);
      syncPaymentUi();
    });
    syncPaymentUi();

    form.addEventListener('submit', async function (event) {
      event.preventDefault();
      if (!form.reportValidity()) return;
      const method = selectedPaymentMethod();
      button.disabled = true;
      button.textContent = method === 'mercadopago' ? 'Creando pago…' : 'Confirmando…';
      try {
        const payload = UI.formDataToObject(form);
        const data = await Api.checkout({
          items: state.cart.map(function (item) { return { productId: item.id, qty: item.qty, size: item.size || '', color: item.color || '' }; }),
          buyerName: payload.buyerName,
          buyerEmail: payload.buyerEmail,
          buyerPhone: payload.buyerPhone,
          address: payload.address,
          note: payload.note,
          paymentMethod: method
        });
        const orders = data.orders || [];
        const codes = orders.map(function (order) { return order.code; });
        Api.lastEmail(payload.buyerEmail);
        state.lastOrders = { codes: codes, email: payload.buyerEmail, at: Date.now() };
        try { sessionStorage.setItem('turbopoder_last_orders', JSON.stringify(state.lastOrders)); } catch (error) {}

        if (method === 'mercadopago') {
          const payment = data.payment || {};
          if (!payment.initPoint) throw new Error('Mercado Pago no devolvió una dirección de pago. Probá de nuevo.');
          savePendingPayment({
            cart: state.cart.slice(),
            draft: payload,
            email: payload.buyerEmail,
            codes: codes,
            at: Date.now()
          });
          state.cart = [];
          state.checkoutDraft = {};
          saveCart();
          window.location.href = payment.initPoint;
          return;
        }

        state.cart = [];
        state.checkoutDraft = {};
        saveCart();
        UI.toast('Pedido confirmado. Te dejamos el detalle.', 'success');
        if (codes.length) navigate('/pedido/' + codes[0] + '?email=' + encodeURIComponent(payload.buyerEmail));
        else navigate('/');
      } catch (error) {
        UI.toast(error.message, 'error');
        button.disabled = false;
        syncPaymentUi();
      }
    });
  }
  /* -------------------------------- pedidos -------------------------------- */

  function readLastOrders() {
    try {
      const raw = sessionStorage.getItem('turbopoder_last_orders');
      return raw ? JSON.parse(raw) : null;
    } catch (error) { return null; }
  }

  function savePendingPayment(data) {
    try { sessionStorage.setItem(PENDING_PAYMENT_KEY, JSON.stringify(data)); } catch (error) {}
  }

  function readPendingPayment() {
    try {
      const raw = sessionStorage.getItem(PENDING_PAYMENT_KEY);
      return raw ? JSON.parse(raw) : null;
    } catch (error) { return null; }
  }

  function clearPendingPayment() {
    try { sessionStorage.removeItem(PENDING_PAYMENT_KEY); } catch (error) {}
  }

  function restorePendingPayment() {
    const pending = readPendingPayment();
    if (!pending) return false;
    if (Array.isArray(pending.cart) && pending.cart.length) {
      state.cart = pending.cart;
      saveCart();
    }
    if (pending.draft) state.checkoutDraft = pending.draft;
    clearPendingPayment();
    return true;
  }

  function rememberOrders(codes, email) {
    state.lastOrders = { codes: codes || [], email: email || '', at: Date.now() };
    try { sessionStorage.setItem('turbopoder_last_orders', JSON.stringify(state.lastOrders)); } catch (error) {}
  }

  function startOrderPayment(code, email, button) {
    if (!code || !email) return;
    if (button) {
      button.disabled = true;
      button.textContent = 'Abriendo Mercado Pago…';
    }
    Api.retryPayment({ code: code, email: email }).then(function (data) {
      const initPoint = data.payment && data.payment.initPoint;
      if (!initPoint) throw new Error('Mercado Pago no devolvió una dirección de pago. Probá de nuevo.');
      savePendingPayment({ cart: [], draft: {}, email: email, codes: [code], at: Date.now() });
      window.location.href = initPoint;
    }).catch(function (error) {
      UI.toast(error.message, 'error');
      if (button) {
        button.disabled = false;
        button.textContent = 'Pagar con Mercado Pago';
      }
    });
  }

  // Mercado Pago vuelve con ?payment_id=...&status=... en la URL. Validamos el
  // pago contra el backend antes de mostrar el pedido como acreditado.
  async function handlePaymentReturn() {
    const params = new URLSearchParams(window.location.search);
    const mp = String(params.get('mp') || '').toLowerCase();
    const paymentId = String(params.get('payment_id') || params.get('collection_id') || '').trim();
    if (!mp && !paymentId) return false;

    const pending = readPendingPayment();
    const email = (pending && pending.email) || Api.lastEmail() || '';
    const clean = window.location.pathname + (window.location.hash || '');
    window.history.replaceState({}, document.title, clean);

    if (!paymentId) {
      if (mp === 'failure') {
        restorePendingPayment();
        UI.toast('El pago no se completó. El carrito sigue intacto para reintentar.', 'error');
        navigate('/carrito');
        return true;
      }
      if (mp === 'pending') {
        UI.toast('El pago quedó pendiente de confirmación.', 'info');
        const codes = (pending && pending.codes) || [];
        if (codes.length) {
          rememberOrders(codes, email);
          navigate('/pedido/' + codes[0] + '?email=' + encodeURIComponent(email));
          return true;
        }
      }
      return false;
    }

    try {
      const data = await Api.confirmPayment(paymentId);
      const codes = data.codes || [];
      const status = String(data.paymentStatus || '').toLowerCase();
      if (status === 'paid') {
        clearPendingPayment();
        Api.lastEmail(email);
        rememberOrders(codes, email);
        UI.toast('Pago acreditado. ¡Gracias!', 'success');
        if (codes.length) navigate('/pedido/' + codes[0] + '?email=' + encodeURIComponent(email));
        return true;
      }
      if (status === 'rejected' || status === 'cancelled') {
        restorePendingPayment();
        UI.toast('El pago fue rechazado. El carrito sigue intacto para reintentar.', 'error');
        navigate('/carrito');
        return true;
      }
      rememberOrders(codes, email);
      UI.toast('El pago quedó pendiente de confirmación.', 'info');
      if (codes.length) navigate('/pedido/' + codes[0] + '?email=' + encodeURIComponent(email));
      return true;
    } catch (error) {
      UI.toast(error.message, 'error');
      return false;
    }
  }


  function orderTrack(status) {
    const steps = ['pendiente', 'confirmado', 'enviado', 'entregado'];
    const labels = { pendiente: 'Recibido', confirmado: 'Confirmado', enviado: 'En camino', entregado: 'Entregado' };
    const current = steps.indexOf(status);
    if (status === 'cancelado') {
      return '<div class="cancelled-note">Este pedido quedó cancelado. Si fue un error, escribile a la tienda.</div>';
    }
    return '<div class="order-track">' + steps.map(function (step, index) {
      const stateClass = index < current ? 'done' : (index === current ? 'current' : 'todo');
      return '<div class="track-step ' + stateClass + '"><span class="track-dot">' + (index < current ? '✓' : String(index + 1)) + '</span>' +
        '<span class="track-label">' + labels[step] + '</span></div>';
    }).join('') + '</div>';
  }

  async function viewOrder(params, code) {
    const email = (params.get('email') || Api.lastEmail() || '').trim();
    const orderCode = decodeURIComponent(code).toUpperCase();

    if (!email) {
      setView('<div class="container">' + pageHead('Seguí tu pedido', 'Necesitamos el código que te dimos al confirmar y el correo de la compra.') +
        trackingFormHtml(orderCode) + '</div>');
      bindTrackingForm();
      return;
    }

    let order;
    try {
      const data = await Api.orderByCode(orderCode, email);
      order = data.order;
    } catch (error) {
      setView('<div class="container">' + pageHead('Ese pedido no aparece', 'Puede que el correo no coincida o que el código esté mal escrito.') +
        trackingFormHtml(orderCode) + errorBlock(error) + '</div>');
      bindTrackingForm();
      return;
    }

    const last = state.lastOrders || readLastOrders();
    const isFresh = last && (last.codes || []).indexOf(order.code) !== -1 && Date.now() - Number(last.at || 0) < 1000 * 60 * 60 * 12;
    const itemRows = (order.items || []).map(function (item) {
      const variant = [item.size, item.color].filter(Boolean).join(' · ');
      return '<div class="summary-row"><span>' + item.qty + ' × ' + esc(item.name) +
        (variant ? ' <span class="order-variant">' + esc(variant) + '</span>' : '') +
        '</span><strong>' + money(Number(item.price) * Number(item.qty)) + '</strong></div>';
    }).join('');
    const freeShipping = order.shippingMode ? order.shippingMode === 'free' : Number(order.subtotal) >= shippingFreeFrom();
    const paymentStatus = String(order.paymentStatus || 'offline').toLowerCase();
    const isPaid = paymentStatus === 'paid';
    const isPendingPayment = paymentStatus === 'pending';
    const isRejectedPayment = paymentStatus === 'rejected' || paymentStatus === 'cancelled';
    const isRefundedPayment = paymentStatus === 'refunded' || paymentStatus === 'charged_back';
    const paymentLabel = isPaid ? 'Acreditado' : (isPendingPayment ? 'Pendiente' : (isRefundedPayment ? 'Reembolsado' : (isRejectedPayment ? 'No completado' : 'A coordinar')));
    const paymentNote = isPaid
      ? 'Pago acreditado con Mercado Pago. Guardá este comprobante.'
      : (isPendingPayment
        ? 'Estamos esperando la confirmación de Mercado Pago. Si no se acreditó, podés reintentar el pago.'
        : (isRefundedPayment
          ? 'Mercado Pago reembolsó este pago. Si tenés dudas, contactá a la tienda.'
          : (isRejectedPayment
            ? 'El pago no se completó. Podés reintentarlo con otro medio desde acá.'
            : 'El pago de los productos se coordina directo con la tienda, al recibir o por el medio que acuerden.')));
    const canRetryPayment = !isPaid && !isRefundedPayment && order.status !== 'cancelado' && (order.paymentMethod === 'mercadopago' || isRejectedPayment);
    const flashTitle = isPaid ? 'Pago acreditado' : (isPendingPayment ? 'Pedido reservado' : 'Pedido confirmado');
    const flashText = isPaid
      ? 'Mercado Pago confirmó el pago. Guardá el código ' + esc(order.code) + ' para seguir el pedido.'
      : (isPendingPayment
        ? 'Guardá el código ' + esc(order.code) + '. Estamos esperando la confirmación de Mercado Pago.'
        : 'Guarda el código ' + esc(order.code) + ': con eso y tu correo podés seguirlo cuando quieras.');

    setView(
      '<div class="container">' +
        '<nav class="breadcrumb"><a href="#/">Inicio</a><span>/</span><span>Seguimiento</span></nav>' +
        (isFresh ? '<div class="order-flash"><span class="flash-check">' + (isPaid ? '✓' : '•') + '</span><div><b>' + flashTitle + '</b><p>' + flashText + '</p></div></div>' : '') +
        '<div class="page-head" style="padding-top:0"><div class="row"><h1>Pedido ' + esc(order.code) + '</h1><span class="status-pill ' + esc(order.status) + '">' + esc(order.status) + '</span></div>' +
        '<p>' + UI.dateLong(order.createdAt) + ' · ' + esc(order.storeName) + '</p></div>' +
        orderTrack(order.status) +
        '<div class="order-layout">' +
          '<div class="summary-card" style="position:static">' +
            '<h2>Lo que pediste</h2>' + itemRows +
            '<div class="summary-row" style="border-top:1px solid var(--line);margin-top:8px;padding-top:12px"><span>Subtotal</span><strong>' + money(order.subtotal) + '</strong></div>' +
            '<div class="summary-row"><span>Envío <span class="tiny muted">' + (freeShipping ? '(lo absorbe la tienda)' : '(según agencia)') + '</span></span><strong class="' + (freeShipping ? 'free-text' : '') + '">' + (freeShipping ? 'Gratis' : 'A cargo del cliente') + '</strong></div>' +
            '<div class="summary-row"><span>Pago <span class="tiny muted">(' + (order.paymentMethod === 'mercadopago' ? 'Mercado Pago' : 'a coordinar') + ')</span></span><strong class="' + (isPaid ? 'free-text' : '') + '">' + paymentLabel + '</strong></div>' +
            '<div class="summary-total"><span>Total productos</span><span>' + money(order.subtotal) + '</span></div>' +
            '<p class="order-ship-note">' + (freeShipping ? 'El envío de este pedido lo absorbe la tienda: no se paga aparte.' : 'El envío se paga en destino. El costo depende de la agencia despachante (Correo Uruguayo, DAC, etc.).') + '</p>' +
            '<p class="order-pay-note' + (isPaid ? ' is-paid' : '') + '">' + paymentNote + '</p>' +
            (canRetryPayment ? '<button class="btn btn-turbo btn-block mt-16" type="button" data-action="pay-order" data-code="' + esc(order.code) + '" data-email="' + esc(order.buyerEmail) + '">Pagar con Mercado Pago</button>' : '') +
          '</div>' +
          '<div class="summary-card" style="position:static">' +
            '<h2>Entrega</h2>' +
            '<div class="summary-row"><span>Recibe</span><strong>' + esc(order.buyerName) + '</strong></div>' +
            '<div class="summary-row"><span>Correo</span><strong>' + esc(order.buyerEmail) + '</strong></div>' +
            (order.buyerPhone ? '<div class="summary-row"><span>Teléfono</span><strong>' + esc(order.buyerPhone) + '</strong></div>' : '') +
            '<div class="summary-row"><span>Dirección</span><strong style="text-align:right;max-width:60%">' + esc(order.address) + '</strong></div>' +
            (order.note ? '<p class="tiny muted mt-16">Nota: ' + esc(order.note) + '</p>' : '') +
            '<a class="btn btn-dark btn-block mt-16" href="#/tienda/' + esc(order.storeSlug) + '">Ir al rincón de ' + esc(order.storeName) + '</a>' +
          '</div>' +
        '</div>' +
        '<div class="row mt-24" style="justify-content:center">' +
          '<button class="btn btn-ghost btn-sm" type="button" id="copyCode">Copiar código</button>' +
          '<a class="btn btn-turbo btn-sm" href="#/catalogo">Seguir mirando</a>' +
        '</div>' +
      '</div>'
    );

    const copy = document.getElementById('copyCode');
    if (copy) copy.addEventListener('click', function () {
      copyText(order.code).then(function () { UI.toast('Código copiado.', 'success'); });
    });
  }

  function trackingFormHtml(prefillCode) {
    return '<form id="trackingForm" class="summary-card" style="position:static;max-width:560px">' +
      '<div class="form-grid">' +
        '<label class="field full"><span>Código de pedido</span><input class="input" name="code" required value="' + esc(prefillCode || '') + '" placeholder="RT-XXXXXX" autocomplete="off" /></label>' +
        '<label class="field full"><span>Correo de la compra</span><input class="input" name="email" type="email" required value="' + esc(Api.lastEmail()) + '" placeholder="vos@correo.com" /></label>' +
      '</div>' +
      '<button class="btn btn-turbo btn-block mt-16" type="submit">Buscar pedido</button>' +
    '</form>';
  }

  function bindTrackingForm() {
    const form = document.getElementById('trackingForm');
    if (!form) return;
    form.addEventListener('submit', function (event) {
      event.preventDefault();
      if (!form.reportValidity()) return;
      const data = UI.formDataToObject(form);
      navigate('/pedido/' + encodeURIComponent(String(data.code).trim().toUpperCase()) + '?email=' + encodeURIComponent(String(data.email).trim()));
    });
  }

  async function viewTracking() {
    setView('<div class="container">' + pageHead('Seguí tu pedido', 'Poné el código y el correo con el que compraste. Te mostramos en qué anda.') +
      trackingFormHtml('') + '</div>');
    bindTrackingForm();
  }
  /* ----------------------------- administración ---------------------------- */

  function adminLoginHtml(message) {
    return '<div class="admin-gate"><div class="admin-gate-card">' +
      '<span class="eyebrow">Acceso restringido</span>' +
      '<h2>Panel del rincón</h2>' +
      '<p class="muted">Entrá con tu cuenta de Surface. Solo las cuentas con permisos pueden armar tiendas y cargar productos.</p>' +
      '<form id="adminLoginForm" class="admin-login-form" novalidate>' +
        '<label class="field"><span>Usuario de Surface</span><input class="input" name="username" required autocomplete="username" placeholder="Tu usuario" /></label>' +
        '<label class="field"><span>Contraseña</span><input class="input" name="password" type="password" required autocomplete="current-password" placeholder="Tu contraseña" /></label>' +
        '<p class="form-error" id="adminLoginError">' + esc(message || '') + '</p>' +
        '<button class="btn btn-turbo btn-block" type="submit">Entrar al panel</button>' +
      '</form>' +
      '<p class="tiny muted mt-16">OceanandWild administra desde acá quién puede entrar y cargar contenido.</p>' +
    '</div></div>';
  }

  function bindAdminLogin(root) {
    const form = root && root.querySelector('#adminLoginForm');
    if (!form) return;
    form.addEventListener('submit', async function (event) {
      event.preventDefault();
      const button = form.querySelector('button[type="submit"]');
      const errorBox = document.getElementById('adminLoginError');
      if (errorBox) errorBox.textContent = '';
      if (!form.reportValidity()) return;
      button.disabled = true;
      const original = button.textContent;
      button.textContent = 'Entrando…';
      try {
        const payload = UI.formDataToObject(form);
        Api.clearSession();
        const login = await Api.surfaceLogin({ username: payload.username, password: payload.password, client: 'ows' });
        if (!login || !login.token) throw new Error('Surface no devolvió una sesión.');
        Api.setSession(login.token, null);
        const me = await Api.me();
        if (!me.isAdmin) {
          Api.clearSession();
          throw new Error('Esa cuenta no tiene permisos de administración.');
        }
        const user = Object.assign({}, me.user, { isAdmin: true, isOwner: Boolean(me.isOwner) });
        applySession(user, login.token);
        UI.toast('Bienvenido, ' + me.user.username + '.', 'success');
        navigate('/admin?tab=tiendas');
      } catch (error) {
        if (errorBox) errorBox.textContent = error.message;
        UI.toast(error.message, 'error');
        button.disabled = false;
        button.textContent = original;
      }
    });
  }

  function adminHref(tab, storeId, status, q) {
    const params = new URLSearchParams();
    params.set('tab', tab || 'tiendas');
    if (storeId) params.set('store', storeId);
    if (status) params.set('status', status);
    if (q) params.set('q', q);
    return '#/admin?' + params.toString();
  }

  function statCard(label, value, accent) {
    return '<div class="stat-card' + (accent ? ' accent' : '') + '"><span>' + label + '</span><strong>' + value + '</strong></div>';
  }

  function storeInitial(name) {
    const value = String(name || '').trim();
    return value ? value.charAt(0).toUpperCase() : '·';
  }

  function adminStoresHtml(stores) {
    if (!stores.length) {
      return emptyBlock('🏪', 'Todavía no hay tiendas', 'Creá el primer rincón y después cargale productos. El catálogo público se arma solo.', '', '') +
        '<div class="row mt-16" style="justify-content:center"><button class="btn btn-turbo" type="button" data-action="new-store">Crear la primera tienda</button></div>';
    }
    return stores.map(function (store) {
      return '<div class="admin-row">' +
        '<a class="cart-thumb" href="#/tienda/' + esc(store.slug) + '" style="--glow:' + esc(store.accent) + '">' + esc(store.emoji || storeInitial(store.name)) + '</a>' +
        '<div class="admin-row-info"><b>' + esc(store.name) + (store.activeProducts ? '' : ' <span class="tiny muted">· sin productos activos</span>') + '</b>' +
        '<small>' + (store.products || 0) + (store.products === 1 ? ' producto' : ' productos') + ' · ' + (store.orders || 0) + (store.orders === 1 ? ' pedido' : ' pedidos') + '</small>' +
        '<small class="muted">' + esc(UI.truncate(store.tagline || '', 90)) + '</small></div>' +
        '<div class="admin-row-actions">' +
          '<button class="mini-icon" type="button" data-action="new-product" data-store="' + store.id + '" title="Cargar producto">' + icon('plus', 15) + '</button>' +
          '<button class="btn btn-ghost btn-sm admin-row-import" type="button" data-action="import-products" data-store="' + store.id + '" title="Traer productos de otras tiendas">' + icon('download', 14) + ' Importar</button>' +
          '<button class="mini-icon" type="button" data-action="edit-store" data-id="' + store.id + '" title="Editar tienda">' + icon('edit', 15) + '</button>' +
          '<button class="mini-icon danger" type="button" data-action="delete-store" data-id="' + store.id + '" title="Eliminar tienda">' + icon('trash', 15) + '</button>' +
        '</div></div>';
    }).join('');
  }

  function importNorm(value) {
    return String(value || '').toLowerCase().normalize('NFD').replace(/[\u0300-\u036f]/g, '');
  }

  function importStoreOptions(stores, selectedId) {
    return stores.map(function (store) {
      return '<option value="' + store.id + '"' + (Number(store.id) === Number(selectedId) ? ' selected' : '') + '>' +
        esc((store.emoji ? store.emoji + ' ' : '') + store.name) + '</option>';
    }).join('');
  }

  function importRowHtml(product) {
    const images = Array.isArray(product.images) ? product.images : [];
    const thumb = '<span class="tp-import-emoji">' + esc(product.emoji || '📦') + '</span>' +
      (images.length ? '<img src="' + esc(images[0]) + '" alt="" loading="lazy" />' : '');
    const paused = product.status && product.status !== 'activo';
    const stock = Number(product.stock) || 0;
    return '<label class="tp-import-row">' +
      '<span class="tp-import-check"><input type="checkbox" data-import-id="' + product.id + '" /></span>' +
      '<span class="tp-import-thumb">' + thumb + '</span>' +
      '<span class="tp-import-main"><b>' + esc(product.name) + '</b>' +
        '<small>' + esc(product.storeName || 'Otra tienda') + ' · ' + esc(product.category || 'Otros') + '</small></span>' +
      '<span class="tp-import-side"><b>' + money(product.price) + '</b>' +
        '<small>' + stock + ' en stock' + (paused ? ' · Pausado' : '') + '</small></span>' +
      '</label>';
  }

  function openImportProducts(storeId) {
    const stores = state.adminStores || [];
    const start = findStore(storeId);
    if (!start) {
      UI.toast('No encontramos esa tienda. Recargá el panel.', 'error');
      return;
    }
    let destinationId = Number(start.id);
    let originId = 0;
    let query = '';
    let all = [];
    let loading = true;
    const picked = new Set();

    const dialog = UI.modal(
      '<div class="tp-import">' +
        '<div class="tp-import-filters">' +
          '<label class="field"><span>Tienda que recibe</span><select id="tpImportStore">' + importStoreOptions(stores, destinationId) + '</select></label>' +
          '<label class="field"><span>Buscar</span><input class="input" id="tpImportSearch" type="search" placeholder="Nombre, categoría o tienda" autocomplete="off" /></label>' +
          '<label class="field"><span>Origen</span><select id="tpImportOrigin"><option value="0">Todas las tiendas</option></select></label>' +
        '</div>' +
        '<div class="tp-import-bar">' +
          '<span class="tp-import-count" id="tpImportCount">0 productos elegidos</span>' +
          '<label class="tp-import-all"><input type="checkbox" id="tpImportAll" /> Elegir todos</label>' +
        '</div>' +
        '<div class="tp-import-list" id="tpImportList"></div>' +
        '<p class="tp-import-note">Se copian fotos, precio, stock y detalles. Los productos pausados se copian pausados.</p>' +
        '<div class="modal-foot">' +
          '<span class="tp-import-summary" id="tpImportSummary"></span>' +
          '<button class="btn btn-dark" type="button" data-modal-close>Cancelar</button>' +
          '<button class="btn btn-turbo" type="button" id="tpImportGo" disabled>Importar</button>' +
        '</div>' +
      '</div>',
      {
        title: 'Importar productos',
        subtitle: 'Traé a ' + start.name + ' lo que ya está cargado en otra tienda.',
        label: 'Importar productos',
        size: 'wide'
      }
    );

    const root = dialog.element;
    const modalCard = root.querySelector('.modal');
    if (modalCard) modalCard.classList.add('modal-import');
    const destSelect = root.querySelector('#tpImportStore');
    const searchInput = root.querySelector('#tpImportSearch');
    const originSelect = root.querySelector('#tpImportOrigin');
    const allCheck = root.querySelector('#tpImportAll');
    const count = root.querySelector('#tpImportCount');
    const list = root.querySelector('#tpImportList');
    const summary = root.querySelector('#tpImportSummary');
    const go = root.querySelector('#tpImportGo');

    function destination() {
      return findStore(destinationId) || start;
    }

    function candidates() {
      const needle = importNorm(query);
      return all.filter(function (product) {
        if (Number(product.storeId) === destinationId) return false;
        if (originId && Number(product.storeId) !== originId) return false;
        if (!needle) return true;
        return importNorm([product.name, product.storeName, product.category, product.description, product.brand].join(' ')).indexOf(needle) !== -1;
      }).sort(function (a, b) {
        return String(a.name || '').localeCompare(String(b.name || ''), 'es');
      });
    }

    function paintRows(rows) {
      list.querySelectorAll('[data-import-id]').forEach(function (checkbox) {
        const isPicked = picked.has(Number(checkbox.getAttribute('data-import-id')));
        checkbox.checked = isPicked;
        const row = checkbox.closest('.tp-import-row');
        if (row) row.classList.toggle('is-picked', isPicked);
      });
      const selectedVisible = rows.filter(function (product) { return picked.has(Number(product.id)); }).length;
      allCheck.disabled = loading || !rows.length;
      allCheck.checked = !loading && rows.length > 0 && selectedVisible === rows.length;
      allCheck.indeterminate = !loading && selectedVisible > 0 && selectedVisible < rows.length;
    }

    function sync(rows) {
      if (loading) {
        count.textContent = 'Cargando productos…';
        go.disabled = true;
        go.textContent = 'Importar';
        summary.textContent = 'Esperá un momento.';
        allCheck.disabled = true;
        allCheck.checked = false;
        allCheck.indeterminate = false;
        return;
      }
      const visible = rows || candidates();
      const total = picked.size;
      const dest = destination();
      count.textContent = total + (total === 1 ? ' producto elegido' : ' productos elegidos');
      go.disabled = !total;
      go.textContent = total ? 'Importar ' + total : 'Importar';
      summary.textContent = total
        ? 'Se ' + (total === 1 ? 'crea 1 producto' : 'crean ' + total + ' productos') + ' en ' + dest.name + '.'
        : 'Elegí al menos un producto.';
      paintRows(visible);
    }

    function renderOrigins() {
      const available = stores.filter(function (store) {
        return Number(store.id) !== destinationId && all.some(function (product) { return Number(product.storeId) === Number(store.id); });
      });
      if (originId && !available.some(function (store) { return Number(store.id) === originId; })) originId = 0;
      originSelect.innerHTML = '<option value="0">Todas las tiendas</option>' + available.map(function (store) {
        return '<option value="' + store.id + '"' + (Number(store.id) === originId ? ' selected' : '') + '>' +
          esc((store.emoji ? store.emoji + ' ' : '') + store.name) + '</option>';
      }).join('');
      originSelect.value = String(originId);
    }

    function renderList() {
      if (loading) {
        list.innerHTML = '<div class="tp-import-loading">Cargando productos…</div>';
        sync([]);
        return;
      }
      const rows = candidates();
      list.innerHTML = rows.length
        ? rows.map(importRowHtml).join('')
        : '<div class="tp-import-empty">' + (all.length ? 'No hay productos que coincidan con esa búsqueda.' : 'Todavía no hay productos en otras tiendas.') + '</div>';
      list.querySelectorAll('img').forEach(function (img) {
        img.addEventListener('error', function () { img.remove(); }, { once: true });
      });
      sync(rows);
    }

    destSelect.addEventListener('change', function () {
      destinationId = Number(destSelect.value) || start.id;
      picked.clear();
      originId = 0;
      const dest = destination();
      const subtitle = root.querySelector('.modal-head p');
      if (subtitle) subtitle.textContent = 'Traé a ' + dest.name + ' lo que ya está cargado en otra tienda.';
      renderOrigins();
      renderList();
    });

    searchInput.addEventListener('input', function () {
      query = searchInput.value;
      renderList();
    });

    originSelect.addEventListener('change', function () {
      originId = Number(originSelect.value) || 0;
      renderList();
    });

    allCheck.addEventListener('change', function () {
      const rows = candidates();
      rows.forEach(function (product) {
        if (allCheck.checked) picked.add(Number(product.id));
        else picked.delete(Number(product.id));
      });
      sync(rows);
    });

    list.addEventListener('change', function (event) {
      const checkbox = event.target.closest('[data-import-id]');
      if (!checkbox) return;
      const productId = Number(checkbox.getAttribute('data-import-id'));
      if (checkbox.checked) picked.add(productId);
      else picked.delete(productId);
      const row = checkbox.closest('.tp-import-row');
      if (row) row.classList.toggle('is-picked', checkbox.checked);
      sync();
    });

    go.addEventListener('click', function () {
      if (loading || !picked.size) return;
      const items = Array.from(picked).map(function (id) {
        return all.find(function (product) { return Number(product.id) === Number(id); });
      }).filter(Boolean);
      if (!items.length) return;
      const dest = destination();
      const total = items.length;
      let imported = 0;
      let failed = 0;
      let stopMessage = '';
      destSelect.disabled = true;
      searchInput.disabled = true;
      originSelect.disabled = true;
      allCheck.disabled = true;
      go.disabled = true;
      list.querySelectorAll('input').forEach(function (input) { input.disabled = true; });

      (async function () {
        for (let index = 0; index < items.length; index++) {
          const product = items[index];
          go.textContent = 'Importando ' + (index + 1) + ' de ' + total + '…';
          const data = new FormData();
          data.append('storeId', destinationId);
          data.append('name', product.name || '');
          data.append('description', product.description || '');
          data.append('price', product.price);
          data.append('stock', product.stock == null ? 1 : product.stock);
          data.append('category', product.category || 'Otros');
          data.append('emoji', product.emoji || '📦');
          data.append('status', product.status === 'pausado' ? 'pausado' : 'activo');
          if (Array.isArray(product.images) && product.images.length) data.append('imageUrls', JSON.stringify(product.images.slice(0, 12)));
          else if (product.imageUrl) data.append('imageUrl', product.imageUrl);
          if (Array.isArray(product.videoUrls) && product.videoUrls.length) data.append('videoUrls', JSON.stringify(product.videoUrls.slice(0, 2)));
          if (Array.isArray(product.sizes) && product.sizes.length) data.append('sizes', JSON.stringify(product.sizes));
          if (Array.isArray(product.colors) && product.colors.length) data.append('colors', JSON.stringify(product.colors));
          if (Array.isArray(product.attributes) && product.attributes.length) data.append('attributes', JSON.stringify(product.attributes));
          if (product.condition) data.append('condition', product.condition);
          if (product.brand) data.append('brand', product.brand);
          if (product.measurements) data.append('measurements', product.measurements);
          try {
            await Api.createProduct(data);
            imported++;
          } catch (error) {
            if (error.status === 401 || error.status === 403) {
              stopMessage = 'Tu sesión venció. Volvé a entrar.';
              break;
            }
            if (error.status === 429) {
              stopMessage = error.message;
              break;
            }
            failed++;
          }
        }
        dialog.close();
        invalidateMeta();
        renderRoute();
        if (stopMessage) {
          UI.toast(stopMessage + (imported ? ' Se importaron ' + imported + '.' : ''), 'error');
        } else if (failed) {
          const kept = imported ? imported + (imported === 1 ? ' producto se importó. ' : ' productos se importaron. ') : '';
          UI.toast(kept + failed + (failed === 1 ? ' no se pudo importar.' : ' no se pudieron importar.'), 'error');
        } else if (imported) {
          UI.toast(imported === 1 ? 'Producto importado en ' + dest.name + '.' : imported + ' productos importados en ' + dest.name + '.', 'success');
        }
      })();
    });

    renderList();

    Api.adminProducts().then(function (data) {
      all = ((data && data.products) || []).filter(Boolean);
      loading = false;
      renderOrigins();
      renderList();
    }).catch(function (error) {
      loading = false;
      list.innerHTML = '<div class="tp-import-empty">No pudimos cargar los productos.<br><small>' + esc(error.message) + '</small></div>';
      sync([]);
      UI.toast(error.message, 'error');
    });
  }

  function adminProductsHtml(products, stores) {
    if (!stores.length) {
      return emptyBlock('🏪', 'Primero armá una tienda', 'Los productos viven dentro de un rincón. Creá uno y volvé a esta pestaña.', '#/admin?tab=tiendas', 'Ir a tiendas');
    }
    if (!products.length) {
      return emptyBlock('📦', 'La vidriera está vacía', 'Cargá el primer producto con sus fotos, precio y stock.', '', '') +
        '<div class="row mt-16" style="justify-content:center"><button class="btn btn-turbo" type="button" data-action="new-product" data-store="' + stores[0].id + '">Cargar el primero</button></div>';
    }
    return '<div class="row mb-16"><span class="tiny muted">' + products.length + (products.length === 1 ? ' producto' : ' productos') + '</span>' +
      '<span class="spacer"></span><button class="btn btn-turbo btn-sm" type="button" data-action="new-product" data-store="' + stores[0].id + '">+ Nuevo producto</button></div>' +
      '<div class="admin-list">' + products.map(function (product) {
        const thumb = product.imageUrl ? '<img src="' + esc(product.imageUrl) + '" alt="" />' : esc(product.emoji);
        const extras = [];
        if (product.images && product.images.length > 1) extras.push(product.images.length + ' fotos');
        if (product.videoUrls && product.videoUrls.length) extras.push('video');
        if (product.sizes && product.sizes.length) extras.push(product.sizes.length + (product.sizes.length === 1 ? ' talle' : ' talles'));
        if (product.colors && product.colors.length) extras.push(product.colors.length + (product.colors.length === 1 ? ' color' : ' colores'));
        return '<div class="admin-row">' +
          '<a class="cart-thumb" href="#/producto/' + product.id + '" style="--glow:' + esc(product.storeAccent) + '">' + thumb + '</a>' +
          '<div class="admin-row-info"><b>' + esc(product.name) + (product.status === 'pausado' ? ' <span class="tiny muted">· pausado</span>' : '') + '</b>' +
          '<small>' + esc(product.storeName) + ' · ' + money(product.price) + ' · ' + product.stock + ' en stock' + (extras.length ? ' · ' + extras.join(' · ') : '') + '</small></div>' +
          '<div class="admin-row-actions">' +
            '<button class="mini-icon" type="button" data-action="toggle-product" data-id="' + product.id + '" title="' + (product.status === 'activo' ? 'Pausar' : 'Activar') + '">' + icon(product.status === 'activo' ? 'eye' : 'pause', 15) + '</button>' +
            '<button class="mini-icon" type="button" data-action="edit-product" data-id="' + product.id + '" title="Editar">' + icon('edit', 15) + '</button>' +
            '<button class="mini-icon danger" type="button" data-action="delete-product" data-id="' + product.id + '" title="Eliminar">' + icon('trash', 15) + '</button>' +
          '</div></div>';
      }).join('') + '</div>';
  }

  function adminCategoriesHtml(categories) {
    const list = categories || [];
    const head = '<div class="row mb-16" style="justify-content:space-between">' +
      '<p class="muted" style="font-size:14px">' + list.length + (list.length === 1 ? ' categoría' : ' categorías') + ' disponibles para clasificar productos.</p>' +
      '<button class="btn btn-turbo btn-sm" type="button" data-action="new-category">+ Nueva categoría</button></div>';
    if (!list.length) {
      return head + emptyBlock('🏷️', 'Todavía no hay categorías', 'Creá la primera para poder clasificar los productos del catálogo.', '', '');
    }
    return head + '<div class="admin-list">' + list.map(function (category) {
      const total = Number(category.products || 0);
      const active = Number(category.activeProducts || 0);
      const isFallback = String(category.name).toLowerCase() === 'otros';
      const canDelete = !isFallback && total === 0;
      let detail = total ? total + (total === 1 ? ' producto' : ' productos') : 'Sin productos';
      if (active !== total) detail += ' · ' + active + (active === 1 ? ' activo' : ' activos');
      if (isFallback) detail += ' · Categoría de respaldo';
      return '<div class="admin-row">' +
        '<span class="cart-thumb" style="--glow:#d9ff3c">🏷️</span>' +
        '<div class="admin-row-info"><b>' + esc(category.name) + '</b><small>' + detail + '</small></div>' +
        '<div class="admin-row-actions">' +
          '<button class="mini-icon danger" type="button" data-action="delete-category" data-id="' + category.id + '" title="' +
            (canDelete ? 'Eliminar categoría' : (isFallback ? 'Otros no se puede borrar' : 'Movés sus productos antes de borrarla')) +
          '"' + (canDelete ? '' : ' disabled') + '>' + icon('trash', 15) + '</button>' +
        '</div></div>';
    }).join('') + '</div>';
  }

  function adminOrdersHtml(orders, status, storeFilter) {
    const statuses = ['todos', 'pendiente', 'confirmado', 'enviado', 'entregado', 'cancelado'];
    const chips = '<div class="store-switch">' + statuses.map(function (value) {
      const active = value === 'todos' ? !status : status === value;
      return '<a class="chip' + (active ? ' is-active' : '') + '" href="' + adminHref('pedidos', storeFilter, value === 'todos' ? '' : value) + '">' + (value === 'todos' ? 'Todos' : value.charAt(0).toUpperCase() + value.slice(1)) + '</a>';
    }).join('') + '</div>';
    if (!orders.length) {
      return chips + emptyBlock('🧾', 'No hay pedidos con ese filtro', 'Cuando alguien compre, el pedido aparece acá con sus datos y su estado.', '', '');
    }
    return chips + orders.map(function (order) { return UI.orderCard(order, { editable: true }); }).join('');
  }

  function adminAdminsHtml(admins, query) {
    return '<div class="admin-intro"><p class="muted">Estas son las cuentas de Surface que pueden entrar al panel. Solo OceanandWild puede dar o quitar permisos.</p></div>' +
      '<form class="head-search admin-search" id="adminSearchForm" role="search">' + icon('search', 16) +
        '<input type="search" name="q" value="' + esc(query || '') + '" placeholder="Buscar una cuenta de Surface…" />' +
        '<button class="btn btn-turbo btn-sm" type="submit">Buscar</button></form>' +
      (admins.length ? '<div class="admin-list">' + admins.map(function (account) {
        const badges = (account.isOwner ? '<span class="admin-badge owner">Cuenta principal</span>' : '') +
          (account.isAdmin ? '<span class="admin-badge">Admin</span>' : '<span class="admin-badge off">Sin acceso</span>');
        return '<div class="admin-row">' +
          '<span class="admin-avatar">' + esc(String(account.username || '?').charAt(0).toUpperCase()) + '</span>' +
          '<div class="admin-row-info"><b>' + esc(account.username) + '</b><small>' + badges + '</small></div>' +
          '<div class="admin-row-actions">' + (account.isOwner
            ? '<span class="tiny muted">No se puede cambiar</span>'
            : '<button class="btn btn-ghost btn-sm" type="button" data-action="toggle-admin" data-id="' + account.id + '" data-admin="' + (account.flag ? 'true' : 'false') + '">' + (account.flag ? 'Quitar admin' : 'Hacer admin') + '</button>') +
          '</div></div>';
      }).join('') + '</div>' : emptyBlock('🔎', 'No encontramos esa cuenta', 'Probá con otro nombre de usuario de Surface.', '', ''));
  }

  async function viewAdmin(params) {
    await getMeta().catch(function () {});
    const user = await ensureAdmin();
    if (!user) {
      setView('<div class="container">' + pageHead('Administración', 'Tiendas, productos y pedidos del rincón.') +
        '<div id="adminLogin">' + adminLoginHtml('') + '</div></div>');
      bindAdminLogin(document.getElementById('adminLogin'));
      return;
    }

    let tab = ['tiendas', 'productos', 'categorias', 'pedidos', 'admins'].indexOf(params.get('tab')) !== -1 ? params.get('tab') : 'tiendas';
    if (tab === 'admins' && !user.isOwner) tab = 'tiendas';
    const storeFilter = Number(params.get('store') || 0);
    const statusFilter = ['pendiente', 'confirmado', 'enviado', 'entregado', 'cancelado'].indexOf(params.get('status')) !== -1 ? params.get('status') : '';
    const query = String(params.get('q') || '').trim();
    setView('<div class="container">' + pageHead('Administración', 'Armá las tiendas, cargá productos y seguí los pedidos.') +
      '<div class="admin-session"><span class="admin-session-user">@' + esc(user.username) + '</span>' +
        '<span class="admin-badge' + (user.isOwner ? ' owner' : '') + '">' + (user.isOwner ? 'Cuenta principal' : 'Admin') + '</span>' +
        '<div class="admin-session-actions">' +
          '<button class="btn btn-turbo btn-sm" type="button" data-chat-open="inbox">' + icon('chat', 15) + ' Mensajes <span class="admin-chat-unread" id="adminChatUnread" hidden></span></button>' +
          '<button class="btn btn-ghost btn-sm" type="button" data-action="logout">Cerrar sesión</button>' +
       '</div></div>' +
      '<div class="dash-top" id="adminStats">' + UI.skeletonGrid(5) + '</div>' +
      '<div id="adminBody">' + UI.skeletonGrid(4) + '</div></div>');

    try {
      const results = await Promise.all([
        Api.adminSummary(),
        Api.adminProducts(storeFilter || undefined),
        Api.adminOrders({ status: statusFilter || undefined, storeId: storeFilter || undefined }),
        user.isOwner ? Api.admins(query) : Promise.resolve({ admins: [] }),
        Api.adminCategories()
      ]);
      const summary = results[0] || {};
      const stores = summary.stores || [];
      const totals = summary.totals || {};
      const products = (results[1] && results[1].products) || [];
      const orders = (results[2] && results[2].orders) || [];
      const admins = (results[3] && results[3].admins) || [];
      const categories = (results[4] && results[4].categories) || [];

      state.adminStores = stores;
      state.adminProducts = products;
      state.adminOrders = orders;
      state.adminCategories = categories;

      const stats = document.getElementById('adminStats');
      if (stats) stats.innerHTML = statCard('Tiendas', totals.stores || 0) +
        statCard('Productos', totals.products || 0) +
        statCard('Pedidos', totals.orders || 0) +
        statCard('Pendientes', totals.pending || 0) +
        statCard('Facturado', money(totals.revenue || 0), true);

      const storeSwitch = stores.length && (tab === 'productos' || tab === 'pedidos') ? '<div class="store-switch">' +
        '<a class="chip' + (!storeFilter ? ' is-active' : '') + '" href="' + adminHref(tab, 0, statusFilter, query) + '">Todos los rincones</a>' +
        stores.map(function (store) {
          return '<a class="chip' + (storeFilter === Number(store.id) ? ' is-active' : '') + '" href="' + adminHref(tab, store.id, statusFilter, query) + '">' + (store.emoji ? esc(store.emoji) + ' ' : '') + esc(store.name) + '</a>';
        }).join('') + '</div>' : '';

      let bodyHtml = '';
      if (tab === 'tiendas') bodyHtml = adminStoresHtml(stores);
      else if (tab === 'productos') bodyHtml = adminProductsHtml(products, stores);
      else if (tab === 'categorias') bodyHtml = adminCategoriesHtml(categories);
      else if (tab === 'pedidos') bodyHtml = adminOrdersHtml(orders, statusFilter, storeFilter);
      else bodyHtml = adminAdminsHtml(admins, query);

      const actions = '<div class="row mb-24" style="justify-content:space-between">' +
        '<p class="muted" style="font-size:14px">' + (totals.activeProducts || 0) + ' productos activos en ' + (totals.stores || 0) + (totals.stores === 1 ? ' tienda' : ' tiendas') + '.</p>' +
        '<div class="row">' +
          (user.isOwner ? '<button class="btn btn-ghost btn-sm" type="button" data-action="import-floret" title="Trae los productos de Floret Shop sin duplicar los existentes">Importar Floret</button>' : '') +
          '<button class="btn btn-ghost btn-sm" type="button" data-action="new-store">Nueva tienda</button>' +
          '<button class="btn btn-turbo btn-sm" type="button" data-action="new-product" data-store="' + (storeFilter || (stores[0] ? stores[0].id : '')) + '"' + (stores.length ? '' : ' disabled') + '>Nuevo producto</button>' +
        '</div></div>';

      const tabs = '<div class="dash-tabs">' +
        '<a class="' + (tab === 'tiendas' ? 'is-active' : '') + '" href="' + adminHref('tiendas') + '">Tiendas <span class="tiny muted">' + (totals.stores || 0) + '</span></a>' +
        '<a class="' + (tab === 'productos' ? 'is-active' : '') + '" href="' + adminHref('productos') + '">Productos <span class="tiny muted">' + (totals.products || 0) + '</span></a>' +
        '<a class="' + (tab === 'categorias' ? 'is-active' : '') + '" href="' + adminHref('categorias') + '">Categorías <span class="tiny muted">' + categories.length + '</span></a>' +
        '<a class="' + (tab === 'pedidos' ? 'is-active' : '') + '" href="' + adminHref('pedidos') + '">Pedidos <span class="tiny muted">' + (totals.pending || 0) + '</span></a>' +
        (user.isOwner ? '<a class="' + (tab === 'admins' ? 'is-active' : '') + '" href="' + adminHref('admins') + '">Admins</a>' : '') +
        '</div>';

      const shippingNote = '<div class="admin-shipping-note">' + icon('package', 16) + '<p><b>Envío:</b> compras desde ' + money(shippingFreeFrom()) + ' por tienda tienen envío gratis: lo absorbe la tienda. Si la compra es menor, el envío corre por cuenta del cliente y el costo depende de la agencia despachante (Correo Uruguayo, DAC, etc.). La tienda no fija ni adelanta ese costo. Aplica a todos los productos y secciones de la tienda.</p><p>El envío se paga en destino. Despachá el pedido y el comprador lo abona al recibirlo: no lo incluyas en el pago de los productos ni lo pagues vos a la agencia.</p></div>';
      const container = document.getElementById('adminBody');
      if (container) container.innerHTML = actions + tabs + storeSwitch + shippingNote + bodyHtml;
      const searchForm = document.getElementById('adminSearchForm');
      if (searchForm) {
        searchForm.addEventListener('submit', function (event) {
          event.preventDefault();
          const value = searchForm.querySelector('input').value.trim();
          navigate('/admin?tab=admins' + (value ? '&q=' + encodeURIComponent(value) : ''));
        });
      }
    } catch (error) {
      if (error.status === 401 || error.status === 403) {
        Api.clearSession();
        state.user = null;
        updateAccount();
        setView('<div class="container">' + pageHead('Administración', 'La sesión no tiene permisos para este panel.') + adminLoginHtml(error.message) + '</div>');
        bindAdminLogin(document.getElementById('view'));
        return;
      }
      const container = document.getElementById('adminBody');
      if (container) container.innerHTML = errorBlock(error);
    }
  }

  /* ------------------------------- modales --------------------------------- */

  const PRODUCT_EMOJIS = ['📦', '🎧', '👟', '🪑', '🕯️', '🎸', '📚', '🪴', '🧸', '🃏', '🍫', '☕', '💻', '🛹', '🎨', '🧵', '📷', '🪐', '⌚', '🍊', '💡', '🔌', '🛋️', '🐈'];
  const PRODUCT_CONDITIONS = ['Nuevo', 'Como nuevo', 'Usado', 'Para repuestos'];
  const QUICK_SIZES = ['XS', 'S', 'M', 'L', 'XL', 'XXL', 'Único', '36', '38', '40', '42', '44', '46'];
  const QUICK_COLORS = ['Negro', 'Blanco', 'Gris', 'Beige', 'Marrón', 'Rojo', 'Rosa', 'Azul', 'Verde', 'Amarillo', 'Naranja', 'Violeta', 'Dorado', 'Plateado'];
  const MAX_PRODUCT_IMAGES = 12;
  const MAX_PRODUCT_VIDEOS = 2;
  const MAX_PRODUCT_SIZES = 20;
  const MAX_PRODUCT_COLORS = 12;
  const MAX_PRODUCT_ATTRIBUTES = 12;

  function pickerHtml(items, hiddenName, current, type, emptyLabel) {
    const value = current == null ? items[0] : String(current);
    if (type === 'accent') {
      return '<div class="accent-picker" data-picker="accent">' + items.map(function (item) {
        return '<button type="button" data-value="' + esc(item) + '" style="background:' + esc(item) + '"' + (item === value ? ' class="is-active"' : '') + ' aria-label="Color ' + esc(item) + '"></button>';
      }).join('') + '</div><input type="hidden" name="' + hiddenName + '" value="' + esc(value) + '" />';
    }
    const allowEmpty = typeof emptyLabel === 'string';
    return '<div class="emoji-picker" data-picker="emoji">' +
      (allowEmpty ? '<button type="button" class="picker-none' + (value ? '' : ' is-active') + '" data-value="" aria-label="Sin emoji">' + esc(emptyLabel) + '</button>' : '') +
      items.map(function (item) {
        return '<button type="button" data-value="' + esc(item) + '"' + (item === value ? ' class="is-active"' : '') + '>' + esc(item) + '</button>';
      }).join('') + '</div><input type="hidden" name="' + hiddenName + '" value="' + esc(value) + '" />';
  }

  function bindPicker(root) {
    root.querySelectorAll('[data-picker]').forEach(function (picker) {
      const hidden = picker.parentElement.querySelector('input[type="hidden"]');
      picker.addEventListener('click', function (event) {
        const button = event.target.closest('[data-value]');
        if (!button) return;
        if (hidden) hidden.value = button.getAttribute('data-value');
        picker.querySelectorAll('[data-value]').forEach(function (item) { item.classList.toggle('is-active', item === button); });
      });
    });
  }

  function storeFormHtml(store, meta) {
    const accents = meta.accents || ACCENTS;
    const emojis = STORE_EMOJIS;
    return '<form id="storeModalForm">' +
      '<div class="form-grid">' +
        '<label class="field full"><span>Nombre</span><input class="input" name="name" required minlength="3" maxlength="60" value="' + esc(store ? store.name : '') + '" placeholder="Cómo se llama el rincón" /></label>' +
        '<label class="field full"><span>Frase corta</span><input class="input" name="tagline" required minlength="6" maxlength="140" value="' + esc(store ? store.tagline : '') + '" placeholder="Qué se encuentra en esta tienda" /></label>' +
        '<label class="field full"><span>Descripción</span><textarea class="textarea" name="description" maxlength="700" placeholder="De dónde sale lo que se vende, cómo se trabaja…">' + esc(store ? store.description : '') + '</textarea></label>' +
        '<div class="field full"><span>Emoji (opcional)</span>' + pickerHtml(emojis, 'emoji', store ? store.emoji : '', 'emoji', 'Sin emoji') + '</div>' +
        '<div class="field full"><span>Color</span>' + pickerHtml(accents, 'accent', store ? store.accent : accents[0], 'accent') + '</div>' +
      '</div>' +
      '<div class="modal-foot"><button class="btn btn-ghost" type="button" data-modal-close>Cancelar</button>' +
      '<button class="btn btn-turbo" type="submit">' + (store ? 'Guardar cambios' : 'Crear tienda') + '</button></div>' +
    '</form>';
  }

  async function openStoreModal(store) {
    const meta = await getMeta();
    const dialog = UI.modal(storeFormHtml(store || null, meta), {
      title: store ? 'Editar ' + store.name : 'Nueva tienda',
      subtitle: store ? 'Cambiá lo que quieras: el link se mantiene.' : 'Después de crearla podés cargarle productos.',
      label: store ? 'Editar tienda' : 'Nueva tienda'
    });
    const form = document.getElementById('storeModalForm');
    if (!form) return;
    bindPicker(form);
    form.addEventListener('submit', async function (event) {
      event.preventDefault();
      if (!form.reportValidity()) return;
      const button = form.querySelector('button[type="submit"]');
      button.disabled = true;
      button.textContent = 'Guardando…';
      try {
        const payload = UI.formDataToObject(form);
        if (store) {
          await Api.updateStore(store.id, payload);
          invalidateMeta();
          dialog.close();
          UI.toast('Tienda actualizada.', 'success');
          renderRoute();
        } else {
          const data = await Api.createStore(payload);
          invalidateMeta();
          dialog.close();
          UI.toast('Tienda creada. Ahora cargale productos.', 'success');
          navigate('/admin?tab=tiendas' + (data.store ? '&store=' + data.store.id : ''));
        }
      } catch (error) {
        UI.toast(error.message, 'error');
        button.disabled = false;
        button.textContent = store ? 'Guardar cambios' : 'Crear tienda';
      }
    });
  }

  function openCategoryModal() {
    const dialog = UI.modal(
      '<form id="categoryModalForm">' +
        '<div class="form-grid">' +
          '<label class="field full"><span>Nombre</span><input class="input" name="name" required minlength="2" maxlength="40" placeholder="Ej: Papelería, Vintage, Plantas…" /></label>' +
        '</div>' +
        '<div class="modal-foot"><button class="btn btn-ghost" type="button" data-modal-close>Cancelar</button>' +
        '<button class="btn btn-turbo" type="submit">Crear categoría</button></div>' +
      '</form>',
      {
        title: 'Nueva categoría',
        subtitle: 'Sumá una categoría para ordenar los productos del rincón.',
        label: 'Nueva categoría'
      }
    );
    const form = document.getElementById('categoryModalForm');
    if (!form) return;
    form.addEventListener('submit', async function (event) {
      event.preventDefault();
      if (!form.reportValidity()) return;
      const button = form.querySelector('button[type="submit"]');
      button.disabled = true;
      button.textContent = 'Creando…';
      try {
        await Api.createCategory(UI.formDataToObject(form));
        invalidateMeta();
        dialog.close();
        UI.toast('Categoría creada.', 'success');
        renderRoute();
      } catch (error) {
        UI.toast(error.message, 'error');
        button.disabled = false;
        button.textContent = 'Crear categoría';
      }
    });
  }

  function productFormHtml(store, product, meta, stores) {
    const categories = (meta.categories && meta.categories.length) ? meta.categories : ['Otros'];
    const currentStore = store || (stores && stores[0]) || null;
    const images = product ? (product.images && product.images.length ? product.images : (product.imageUrl ? [product.imageUrl] : [])) : [];
    const videos = product ? (product.videoUrls || []) : [];
    const sizes = product ? (product.sizes || []) : [];
    const colors = product ? (product.colors || []) : [];
    const attributes = product ? (product.attributes || []) : [];
    const condition = product ? (product.condition || 'Nuevo') : 'Nuevo';
    const storeField = product || !stores || stores.length <= 1
      ? '<input type="hidden" name="storeId" value="' + (currentStore ? currentStore.id : '') + '" />'
      : '<label class="field full"><span>Tienda</span><select name="storeId" required>' + stores.map(function (item) {
          return '<option value="' + item.id + '"' + (currentStore && Number(currentStore.id) === Number(item.id) ? ' selected' : '') + '>' + esc(item.emoji + ' ' + item.name) + '</option>';
        }).join('') + '</select></label>';
    return '<form id="productModalForm" class="product-editor">' +
      storeField +
      '<div class="editor-tabs" role="tablist" aria-label="Secciones del producto">' +
        '<button class="editor-tab is-active" type="button" role="tab" aria-selected="true" data-editor-tab="basico">Básico</button>' +
        '<button class="editor-tab" type="button" role="tab" aria-selected="false" data-editor-tab="media">Fotos y video <span class="editor-count" id="mediaTabCount">' + (images.length + videos.length) + '</span></button>' +
        '<button class="editor-tab" type="button" role="tab" aria-selected="false" data-editor-tab="detalles">Talle y detalles <span class="editor-count" id="detailTabCount">' + (sizes.length + colors.length + attributes.length) + '</span></button>' +
      '</div>' +
      '<section class="editor-panel" data-editor-panel="basico" role="tabpanel">' +
        '<div class="form-grid">' +
          '<label class="field full"><span>Nombre del producto</span><input class="input" name="name" required minlength="2" maxlength="120" value="' + esc(product ? product.name : '') + '" placeholder="Qué es y cómo se reconoce" /></label>' +
          '<label class="field"><span>Precio</span><input class="input" name="price" type="number" min="1" step="0.01" required value="' + (product ? product.price : '') + '" placeholder="0" /></label>' +
          '<label class="field"><span>Stock</span><input class="input" name="stock" type="number" min="0" max="9999" step="1" required value="' + (product ? product.stock : 1) + '" /></label>' +
          '<label class="field"><span>Categoría del producto</span><select name="category">' + categories.map(function (category) {
            return '<option value="' + esc(category) + '"' + ((product ? product.category : 'Otros') === category ? ' selected' : '') + '>' + esc(category) + '</option>';
          }).join('') + '</select></label>' +
          '<label class="field"><span>Estado</span><select name="status"><option value="activo"' + (!product || product.status === 'activo' ? ' selected' : '') + '>Activo</option><option value="pausado"' + (product && product.status === 'pausado' ? ' selected' : '') + '>Pausado</option></select></label>' +
          '<label class="field full"><span>Descripción</span><textarea class="textarea" name="description" maxlength="5000" rows="5" placeholder="Contá qué es, cómo se usa, qué incluye…">' + esc(product ? product.description : '') + '</textarea></label>' +
          '<div class="field full"><span>Emoji (si no hay fotos)</span>' + pickerHtml(PRODUCT_EMOJIS, 'emoji', product ? product.emoji : '📦', 'emoji') + '</div>' +
        '</div>' +
      '</section>' +
      '<section class="editor-panel" data-editor-panel="media" role="tabpanel" hidden>' +
        '<div class="editor-media-head"><div><h3>Fotos</h3><p class="tiny muted">La primera es la portada. Usá las flechas para ordenar. Hasta 12.</p></div><span class="editor-count" id="imageCount"></span></div>' +
        '<div class="media-grid" id="imageList"></div>' +
        '<div class="media-actions">' +
          '<label class="file-drop compact"><input type="file" name="images" accept="image/jpeg,image/png,image/webp" multiple /><span>' + icon('upload', 15) + ' Subir fotos</span></label>' +
          '<div class="inline-add"><input class="input" id="imageUrlInput" type="url" placeholder="https://… link de una foto" /><button class="btn btn-ghost btn-sm" type="button" id="imageUrlAdd">Agregar link</button></div>' +
        '</div>' +
        '<div class="image-preview" id="imagePreview"></div>' +
        '<input type="hidden" name="existingImages" id="existingImagesInput" value="' + esc(JSON.stringify(images)) + '" />' +
        '<div class="editor-divider"></div>' +
        '<div class="editor-media-head"><div><h3>Video</h3><p class="tiny muted">Un clip corto ayuda a mostrar detalles. MP4, WEBM o MOV. Hasta 2.</p></div><span class="editor-count" id="videoCount"></span></div>' +
        '<div class="media-grid media-grid-video" id="videoList"></div>' +
        '<div class="media-actions">' +
          '<label class="file-drop compact"><input type="file" name="videos" accept="video/mp4,video/webm,video/quicktime" multiple /><span>' + icon('upload', 15) + ' Subir video</span></label>' +
          '<div class="inline-add"><input class="input" id="videoUrlInput" type="url" placeholder="https://… link directo al video" /><button class="btn btn-ghost btn-sm" type="button" id="videoUrlAdd">Agregar link</button></div>' +
        '</div>' +
        '<div class="image-preview video-preview" id="videoPreview"></div>' +
        '<input type="hidden" name="existingVideos" id="existingVideosInput" value="' + esc(JSON.stringify(videos)) + '" />' +
      '</section>' +
      '<section class="editor-panel" data-editor-panel="detalles" role="tabpanel" hidden>' +
        '<div class="form-grid">' +
          '<label class="field"><span>Condición</span><select name="condition">' + PRODUCT_CONDITIONS.map(function (item) {
            return '<option value="' + esc(item) + '"' + (condition === item ? ' selected' : '') + '>' + esc(item) + '</option>';
          }).join('') + '</select></label>' +
          '<label class="field"><span>Marca</span><input class="input" name="brand" maxlength="80" value="' + esc(product ? product.brand : '') + '" placeholder="Opcional" /></label>' +
          '<label class="field full"><span>Medidas</span><input class="input" name="measurements" maxlength="200" value="' + esc(product ? product.measurements : '') + '" placeholder="Ej: 30 × 20 × 10 cm" /></label>' +
          '<div class="field full"><span>Talles</span><div class="chip-editor">' +
            '<div class="chip-list" id="sizeList"></div>' +
            '<div class="chip-add"><input class="input" id="sizeInput" maxlength="30" placeholder="Escribí un talle y tocá Agregar" /><button class="btn btn-ghost btn-sm" type="button" id="sizeAdd">Agregar</button></div>' +
            '<div class="chip-suggest" id="sizeSuggest"></div>' +
          '</div><input type="hidden" name="sizes" id="sizesInput" value="' + esc(JSON.stringify(sizes)) + '" /></div>' +
          '<div class="field full"><span>Colores</span><div class="chip-editor">' +
            '<div class="chip-list" id="colorList"></div>' +
            '<div class="chip-add"><input class="input" id="colorInput" maxlength="30" placeholder="Escribí un color y tocá Agregar" /><button class="btn btn-ghost btn-sm" type="button" id="colorAdd">Agregar</button></div>' +
            '<div class="chip-suggest" id="colorSuggest"></div>' +
          '</div><input type="hidden" name="colors" id="colorsInput" value="' + esc(JSON.stringify(colors)) + '" /></div>' +
          '<div class="field full"><span>Detalles adicionales</span><div class="attr-editor">' +
            '<div class="attr-list" id="attrList"></div>' +
            '<button class="btn btn-ghost btn-sm" type="button" id="attrAdd">+ Agregar detalle</button>' +
          '</div><input type="hidden" name="attributes" id="attributesInput" value="' + esc(JSON.stringify(attributes)) + '" /></div>' +
        '</div>' +
      '</section>' +
      '<div class="modal-foot"><button class="btn btn-ghost" type="button" data-modal-close>Cancelar</button>' +
      '<button class="btn btn-turbo" type="submit">' + (product ? 'Guardar cambios' : 'Cargar producto') + '</button></div>' +
    '</form>';
  }

  function bindProductEditor(form, product) {
    let images = product ? (product.images && product.images.length ? product.images.slice(0, MAX_PRODUCT_IMAGES) : (product.imageUrl ? [product.imageUrl] : [])) : [];
    let videos = product ? (product.videoUrls || []).slice(0, MAX_PRODUCT_VIDEOS) : [];
    let sizes = product ? (product.sizes || []).slice(0, MAX_PRODUCT_SIZES) : [];
    let colors = product ? (product.colors || []).slice(0, MAX_PRODUCT_COLORS) : [];
    let attributes = product && Array.isArray(product.attributes)
      ? product.attributes.map(function (item) { return { label: String(item.label || ''), value: String(item.value || '') }; })
      : [];

    const imagesInput = document.getElementById('existingImagesInput');
    const videosInput = document.getElementById('existingVideosInput');
    const sizesInput = document.getElementById('sizesInput');
    const colorsInput = document.getElementById('colorsInput');
    const attributesInput = document.getElementById('attributesInput');

    function countAttributes() {
      return attributes.filter(function (item) { return item.label.trim() && item.value.trim(); }).length;
    }

    function updateCounts() {
      const imageCount = document.getElementById('imageCount');
      const videoCount = document.getElementById('videoCount');
      const mediaTabCount = document.getElementById('mediaTabCount');
      const detailTabCount = document.getElementById('detailTabCount');
      if (imageCount) imageCount.textContent = images.length + '/' + MAX_PRODUCT_IMAGES;
      if (videoCount) videoCount.textContent = videos.length + '/' + MAX_PRODUCT_VIDEOS;
      if (mediaTabCount) mediaTabCount.textContent = String(images.length + videos.length);
      if (detailTabCount) detailTabCount.textContent = String(sizes.length + colors.length + countAttributes());
    }

    function renderImages() {
      const wrap = document.getElementById('imageList');
      if (!wrap) return;
      wrap.innerHTML = images.length
        ? images.map(function (src, index) {
            return '<figure class="media-item' + (index === 0 ? ' is-cover' : '') + '">' +
              '<img src="' + esc(src) + '" alt="" loading="lazy" />' +
              (index === 0 ? '<figcaption class="media-badge">Portada</figcaption>' : '') +
              '<div class="media-tools">' +
                '<button type="button" data-image-move="-1" data-index="' + index + '" title="Mover antes"' + (index === 0 ? ' disabled' : '') + '>←</button>' +
                '<button type="button" data-image-move="1" data-index="' + index + '" title="Mover después"' + (index === images.length - 1 ? ' disabled' : '') + '>→</button>' +
                '<button type="button" class="danger" data-image-remove="' + index + '" title="Quitar foto">×</button>' +
              '</div>' +
            '</figure>';
          }).join('')
        : '<p class="media-empty">Todavía no hay fotos. Subí una o pegá un link.</p>';
      updateCounts();
    }

    function syncImages() {
      if (imagesInput) imagesInput.value = JSON.stringify(images);
      renderImages();
    }

    function renderVideos() {
      const wrap = document.getElementById('videoList');
      if (!wrap) return;
      wrap.innerHTML = videos.length
        ? videos.map(function (src, index) {
            return '<figure class="media-item media-item-video">' +
              '<video src="' + esc(src) + '" controls preload="metadata" playsinline></video>' +
              '<div class="media-tools"><button type="button" class="danger" data-video-remove="' + index + '" title="Quitar video">×</button></div>' +
            '</figure>';
          }).join('')
        : '<p class="media-empty">Sin video. Es opcional, pero suma.</p>';
      updateCounts();
    }

    function syncVideos() {
      if (videosInput) videosInput.value = JSON.stringify(videos);
      renderVideos();
    }

    function hasLabel(list, value) {
      const wanted = String(value || '').trim().toLowerCase();
      return list.some(function (item) { return String(item).trim().toLowerCase() === wanted; });
    }

    function addLabel(list, value, max) {
      const label = String(value || '').replace(/\s+/g, ' ').trim().slice(0, 30);
      if (!label) return false;
      if (hasLabel(list, label)) return false;
      if (list.length >= max) { UI.toast('Llegaste al máximo de ' + max + '.', 'error'); return false; }
      list.push(label);
      return true;
    }

    function renderSizes() {
      const list = document.getElementById('sizeList');
      const suggest = document.getElementById('sizeSuggest');
      if (list) {
        list.innerHTML = sizes.length
          ? sizes.map(function (size, index) {
              return '<button class="chip chip-removable" type="button" data-size-remove="' + index + '" title="Quitar">' + esc(size) + ' <span>×</span></button>';
            }).join('')
          : '<span class="tiny muted">Sin talles: se vende sin elegir talle.</span>';
      }
      if (suggest) {
        suggest.innerHTML = QUICK_SIZES.map(function (size) {
          return '<button class="chip chip-suggest-btn' + (hasLabel(sizes, size) ? ' is-active' : '') + '" type="button" data-size-quick="' + esc(size) + '">' + esc(size) + '</button>';
        }).join('');
      }
      if (sizesInput) sizesInput.value = JSON.stringify(sizes);
      updateCounts();
    }

    function renderColors() {
      const list = document.getElementById('colorList');
      const suggest = document.getElementById('colorSuggest');
      if (list) {
        list.innerHTML = colors.length
          ? colors.map(function (color, index) {
              const swatch = colorSwatch(color);
              return '<button class="chip chip-removable" type="button" data-color-remove="' + index + '" title="Quitar">' +
                '<span class="color-dot" style="--swatch:' + esc(swatch || 'transparent') + '"></span>' + esc(color) + ' <span>×</span></button>';
            }).join('')
          : '<span class="tiny muted">Sin colores: se vende sin elegir color.</span>';
      }
      if (suggest) {
        suggest.innerHTML = QUICK_COLORS.map(function (color) {
          const swatch = colorSwatch(color);
          return '<button class="chip chip-suggest-btn' + (hasLabel(colors, color) ? ' is-active' : '') + '" type="button" data-color-quick="' + esc(color) + '">' +
            '<span class="color-dot" style="--swatch:' + esc(swatch || 'transparent') + '"></span>' + esc(color) + '</button>';
        }).join('');
      }
      if (colorsInput) colorsInput.value = JSON.stringify(colors);
      updateCounts();
    }

    function syncAttributesHidden() {
      if (attributesInput) {
        attributesInput.value = JSON.stringify(attributes.filter(function (item) {
          return item.label.trim() && item.value.trim();
        }));
      }
      updateCounts();
    }

    function renderAttributes() {
      const list = document.getElementById('attrList');
      if (!list) return;
      list.innerHTML = attributes.length
        ? attributes.map(function (attr, index) {
            return '<div class="attr-row">' +
              '<input class="input" data-attr-label="' + index + '" maxlength="60" placeholder="Detalle (Ej: Material)" value="' + esc(attr.label) + '" />' +
              '<input class="input" data-attr-value="' + index + '" maxlength="120" placeholder="Valor (Ej: Algodón)" value="' + esc(attr.value) + '" />' +
              '<button class="mini-icon danger" type="button" data-attr-remove="' + index + '" title="Quitar detalle">×</button>' +
            '</div>';
          }).join('')
        : '<p class="tiny muted">Sumá material, origen, garantía o lo que ayude a decidir.</p>';
      syncAttributesHidden();
    }

    const imageList = document.getElementById('imageList');
    if (imageList) {
      imageList.addEventListener('click', function (event) {
        const move = event.target.closest('[data-image-move]');
        if (move) {
          const index = Number(move.getAttribute('data-index'));
          const delta = Number(move.getAttribute('data-image-move'));
          const next = index + delta;
          if (next < 0 || next >= images.length) return;
          const temp = images[index];
          images[index] = images[next];
          images[next] = temp;
          syncImages();
          return;
        }
        const remove = event.target.closest('[data-image-remove]');
        if (remove) {
          images.splice(Number(remove.getAttribute('data-image-remove')), 1);
          syncImages();
        }
      });
    }

    const videoList = document.getElementById('videoList');
    if (videoList) {
      videoList.addEventListener('click', function (event) {
        const remove = event.target.closest('[data-video-remove]');
        if (!remove) return;
        videos.splice(Number(remove.getAttribute('data-video-remove')), 1);
        syncVideos();
      });
    }

    const sizeList = document.getElementById('sizeList');
    if (sizeList) {
      sizeList.addEventListener('click', function (event) {
        const remove = event.target.closest('[data-size-remove]');
        if (!remove) return;
        sizes.splice(Number(remove.getAttribute('data-size-remove')), 1);
        renderSizes();
      });
    }
    const sizeSuggest = document.getElementById('sizeSuggest');
    if (sizeSuggest) {
      sizeSuggest.addEventListener('click', function (event) {
        const button = event.target.closest('[data-size-quick]');
        if (!button) return;
        const value = button.getAttribute('data-size-quick');
        if (hasLabel(sizes, value)) sizes = sizes.filter(function (item) { return item.toLowerCase() !== value.toLowerCase(); });
        else addLabel(sizes, value, MAX_PRODUCT_SIZES);
        renderSizes();
      });
    }
    const sizeInput = document.getElementById('sizeInput');
    const sizeAdd = document.getElementById('sizeAdd');
    function addSize() {
      if (!sizeInput) return;
      if (addLabel(sizes, sizeInput.value, MAX_PRODUCT_SIZES)) {
        sizeInput.value = '';
        renderSizes();
      } else {
        UI.toast('Ese talle ya está o no es válido.', 'info');
      }
    }
    if (sizeAdd) sizeAdd.addEventListener('click', addSize);
    if (sizeInput) sizeInput.addEventListener('keydown', function (event) {
      if (event.key === 'Enter') { event.preventDefault(); addSize(); }
    });

    const colorList = document.getElementById('colorList');
    if (colorList) {
      colorList.addEventListener('click', function (event) {
        const remove = event.target.closest('[data-color-remove]');
        if (!remove) return;
        colors.splice(Number(remove.getAttribute('data-color-remove')), 1);
        renderColors();
      });
    }
    const colorSuggest = document.getElementById('colorSuggest');
    if (colorSuggest) {
      colorSuggest.addEventListener('click', function (event) {
        const button = event.target.closest('[data-color-quick]');
        if (!button) return;
        const value = button.getAttribute('data-color-quick');
        if (hasLabel(colors, value)) colors = colors.filter(function (item) { return item.toLowerCase() !== value.toLowerCase(); });
        else addLabel(colors, value, MAX_PRODUCT_COLORS);
        renderColors();
      });
    }
    const colorInput = document.getElementById('colorInput');
    const colorAdd = document.getElementById('colorAdd');
    function addColor() {
      if (!colorInput) return;
      if (addLabel(colors, colorInput.value, MAX_PRODUCT_COLORS)) {
        colorInput.value = '';
        renderColors();
      } else {
        UI.toast('Ese color ya está o no es válido.', 'info');
      }
    }
    if (colorAdd) colorAdd.addEventListener('click', addColor);
    if (colorInput) colorInput.addEventListener('keydown', function (event) {
      if (event.key === 'Enter') { event.preventDefault(); addColor(); }
    });

    const attrList = document.getElementById('attrList');
    if (attrList) {
      attrList.addEventListener('input', function (event) {
        const labelInput = event.target.closest('[data-attr-label]');
        if (labelInput) {
          attributes[Number(labelInput.getAttribute('data-attr-label'))].label = labelInput.value;
          syncAttributesHidden();
          return;
        }
        const valueInput = event.target.closest('[data-attr-value]');
        if (valueInput) {
          attributes[Number(valueInput.getAttribute('data-attr-value'))].value = valueInput.value;
          syncAttributesHidden();
        }
      });
      attrList.addEventListener('click', function (event) {
        const remove = event.target.closest('[data-attr-remove]');
        if (!remove) return;
        attributes.splice(Number(remove.getAttribute('data-attr-remove')), 1);
        renderAttributes();
      });
    }
    const attrAdd = document.getElementById('attrAdd');
    if (attrAdd) attrAdd.addEventListener('click', function () {
      if (attributes.length >= MAX_PRODUCT_ATTRIBUTES) {
        UI.toast('Máximo ' + MAX_PRODUCT_ATTRIBUTES + ' detalles.', 'error');
        return;
      }
      attributes.push({ label: '', value: '' });
      renderAttributes();
      const fields = attrList ? attrList.querySelectorAll('[data-attr-label]') : [];
      if (fields.length) fields[fields.length - 1].focus();
    });

    function trimFileInput(input, max) {
      if (!input.files || input.files.length <= max) return;
      if (typeof DataTransfer === 'undefined') { input.value = ''; return; }
      const transfer = new DataTransfer();
      Array.prototype.slice.call(input.files, 0, max).forEach(function (file) { transfer.items.add(file); });
      input.files = transfer.files;
    }

    const imageFileInput = form.querySelector('input[name="images"]');
    const imagePreview = document.getElementById('imagePreview');
    if (imageFileInput) {
      imageFileInput.addEventListener('change', function () {
        if (!imageFileInput.files || !imageFileInput.files.length) {
          if (imagePreview) imagePreview.innerHTML = '';
          return;
        }
        const available = Math.max(0, MAX_PRODUCT_IMAGES - images.length);
        if (!available) {
          UI.toast('Ya hay ' + MAX_PRODUCT_IMAGES + ' fotos. Quitá una para subir otra.', 'error');
          imageFileInput.value = '';
          if (imagePreview) imagePreview.innerHTML = '';
          return;
        }
        if (imageFileInput.files.length > available) {
          UI.toast('Solo entran ' + available + ' foto' + (available === 1 ? '' : 's') + ' más; tomamos esas.', 'info');
          trimFileInput(imageFileInput, available);
        }
        if (imagePreview) {
          imagePreview.innerHTML = '';
          Array.prototype.slice.call(imageFileInput.files || []).forEach(function (file) {
            const img = document.createElement('img');
            img.src = URL.createObjectURL(file);
            img.alt = file.name;
            imagePreview.appendChild(img);
          });
        }
      });
    }

    const videoFileInput = form.querySelector('input[name="videos"]');
    const videoPreview = document.getElementById('videoPreview');
    if (videoFileInput) {
      videoFileInput.addEventListener('change', function () {
        if (!videoFileInput.files || !videoFileInput.files.length) {
          if (videoPreview) videoPreview.innerHTML = '';
          return;
        }
        const available = Math.max(0, MAX_PRODUCT_VIDEOS - videos.length);
        if (!available) {
          UI.toast('Ya hay ' + MAX_PRODUCT_VIDEOS + ' videos. Quitá uno para subir otro.', 'error');
          videoFileInput.value = '';
          if (videoPreview) videoPreview.innerHTML = '';
          return;
        }
        if (videoFileInput.files.length > available) {
          UI.toast('Solo entran ' + available + ' video' + (available === 1 ? '' : 's') + ' más; tomamos esos.', 'info');
          trimFileInput(videoFileInput, available);
        }
        if (videoPreview) {
          videoPreview.innerHTML = '';
          Array.prototype.slice.call(videoFileInput.files || []).forEach(function (file) {
            const video = document.createElement('video');
            video.src = URL.createObjectURL(file);
            video.controls = true;
            video.muted = true;
            video.preload = 'metadata';
            videoPreview.appendChild(video);
          });
        }
      });
    }

    function addMediaUrl(inputId, list, max, kindLabel) {
      const input = document.getElementById(inputId);
      if (!input) return false;
      const raw = String(input.value || '').trim();
      if (!raw) return false;
      if (list.length >= max) { UI.toast('Máximo ' + max + ' ' + kindLabel + '.', 'error'); return false; }
      let parsed;
      try { parsed = new URL(raw); } catch (error) { UI.toast('Ese link no parece válido.', 'error'); return false; }
      if (!/^https?:$/.test(parsed.protocol)) { UI.toast('El link tiene que empezar con http:// o https://.', 'error'); return false; }
      if (kindLabel === 'videos' && /(youtube\.com|youtu\.be|vimeo\.com|instagram\.com)/i.test(parsed.href)) {
        UI.toast('Ese link no se reproduce directo. Subí el video o usá un link .mp4/.webm.', 'error');
        return false;
      }
      if (list.some(function (item) { return item === parsed.href; })) { UI.toast('Ese link ya está en la lista.', 'info'); return false; }
      list.push(parsed.href);
      input.value = '';
      return true;
    }

    const imageUrlAdd = document.getElementById('imageUrlAdd');
    if (imageUrlAdd) imageUrlAdd.addEventListener('click', function () {
      if (addMediaUrl('imageUrlInput', images, MAX_PRODUCT_IMAGES, 'fotos')) syncImages();
    });
    const imageUrlInput = document.getElementById('imageUrlInput');
    if (imageUrlInput) imageUrlInput.addEventListener('keydown', function (event) {
      if (event.key === 'Enter') {
        event.preventDefault();
        if (addMediaUrl('imageUrlInput', images, MAX_PRODUCT_IMAGES, 'fotos')) syncImages();
      }
    });

    const videoUrlAdd = document.getElementById('videoUrlAdd');
    if (videoUrlAdd) videoUrlAdd.addEventListener('click', function () {
      if (addMediaUrl('videoUrlInput', videos, MAX_PRODUCT_VIDEOS, 'videos')) syncVideos();
    });
    const videoUrlInput = document.getElementById('videoUrlInput');
    if (videoUrlInput) videoUrlInput.addEventListener('keydown', function (event) {
      if (event.key === 'Enter') {
        event.preventDefault();
        if (addMediaUrl('videoUrlInput', videos, MAX_PRODUCT_VIDEOS, 'videos')) syncVideos();
      }
    });

    const tabs = Array.prototype.slice.call(form.querySelectorAll('[data-editor-tab]'));
    const panels = Array.prototype.slice.call(form.querySelectorAll('[data-editor-panel]'));
    function activateTab(name) {
      tabs.forEach(function (tab) {
        const active = tab.getAttribute('data-editor-tab') === name;
        tab.classList.toggle('is-active', active);
        tab.setAttribute('aria-selected', active ? 'true' : 'false');
      });
      panels.forEach(function (panel) {
        panel.hidden = panel.getAttribute('data-editor-panel') !== name;
      });
    }
    tabs.forEach(function (tab) {
      tab.addEventListener('click', function () { activateTab(tab.getAttribute('data-editor-tab')); });
    });
    form.addEventListener('invalid', function (event) {
      const panel = event.target.closest('[data-editor-panel]');
      if (panel) activateTab(panel.getAttribute('data-editor-panel'));
    }, true);

    syncImages();
    syncVideos();
    renderSizes();
    renderColors();
    renderAttributes();
  }

  async function openProductModal(store, product) {
    const stores = state.adminStores || [];
    const currentStore = store || (product && stores.find(function (item) { return Number(item.id) === Number(product.storeId); })) || stores[0];
    if (!currentStore) {
      UI.toast('Primero creá una tienda.', 'error');
      return;
    }
    const meta = await getMeta();
    const dialog = UI.modal(productFormHtml(currentStore, product || null, meta, stores), {
      title: product ? 'Editar producto' : 'Cargar producto',
      subtitle: product ? 'Actualizá precios, stock, fotos, talle y detalles.' : 'Se publica en la tienda apenas lo guardes.',
      label: product ? 'Editar producto' : 'Nuevo producto',
      size: 'wide'
    });
    const form = document.getElementById('productModalForm');
    if (!form) return;
    bindPicker(form);
    bindProductEditor(form, product || null);
    form.addEventListener('submit', async function (event) {
      event.preventDefault();
      if (!form.reportValidity()) return;
      const button = form.querySelector('button[type="submit"]');
      button.disabled = true;
      button.textContent = 'Guardando…';
      try {
        const data = new FormData(form);
        if (product) await Api.updateProduct(product.id, data);
        else await Api.createProduct(data);
        invalidateMeta();
        dialog.close();
        UI.toast(product ? 'Producto actualizado.' : 'Producto publicado.', 'success');
        renderRoute();
      } catch (error) {
        UI.toast(error.message, 'error');
        button.disabled = false;
        button.textContent = product ? 'Guardar cambios' : 'Cargar producto';
      }
    });
  }

  /* -------------------------------- router --------------------------------- */

  function copyText(value) {
    if (navigator.clipboard && window.isSecureContext) return navigator.clipboard.writeText(value);
    return new Promise(function (resolve) {
      const area = document.createElement('textarea');
      area.value = value;
      area.style.position = 'fixed';
      area.style.opacity = '0';
      document.body.appendChild(area);
      area.select();
      try { document.execCommand('copy'); } catch (error) {}
      area.remove();
      resolve();
    });
  }

  function navigate(path) {
    const next = '#' + (path.charAt(0) === '/' ? path : '/' + path);
    if (window.location.hash === next) { renderRoute(); return; }
    window.location.hash = next;
  }

  function setActiveNav(nav) {
    document.querySelectorAll('[data-nav]').forEach(function (link) {
      link.classList.toggle('is-active', link.getAttribute('data-nav') === nav);
    });
  }

  function closeNav() {
    const head = document.getElementById('siteHead');
    const button = document.getElementById('menuBtn');
    if (head) head.classList.remove('nav-open');
    if (button) button.setAttribute('aria-expanded', 'false');
  }

  const ROUTES = [
    { re: /^\/$/, view: viewHome, nav: 'inicio' },
    { re: /^\/catalogo$/, view: viewCatalog, nav: 'catalogo' },
    { re: /^\/tiendas$/, view: viewStores, nav: 'tiendas' },
    { re: /^\/tienda\/([^/]+)$/, view: viewStore, nav: 'tiendas' },
    { re: /^\/producto\/(\d+)$/, view: viewProduct, nav: 'catalogo' },
    { re: /^\/carrito$/, view: viewCart, nav: 'carrito' },
    { re: /^\/pedido\/([^/]+)$/, view: viewOrder, nav: 'carrito' },
    { re: /^\/seguimiento$/, view: viewTracking, nav: 'carrito' },
    { re: /^\/admin$/, view: viewAdmin, nav: 'admin' }
  ];

  function notFoundView() {
    setView('<div class="container">' + pageHead('Te perdiste en el rincón', 'Esta dirección no existe o el producto ya no está colgado.') +
      emptyBlock('🧭', 'No hay nada acá', 'Volvé al inicio o mirá el catálogo completo. Siempre hay algo dando vueltas.', '#/catalogo', 'Ir al catálogo') + '</div>');
  }

  async function renderRoute() {
    closeNav();
    const seq = ++state.renderSeq;
    const parsed = queryFromHash();
    const path = (parsed.path.replace(/\/+$/, '') || '/');
    let match = null;
    for (const route of ROUTES) {
      const found = path.match(route.re);
      if (found) { match = { route: route, parts: found }; break; }
    }
    if (!match) { notFoundView(); return; }
    setActiveNav(match.route.nav);
    window.scrollTo(0, 0);
    try {
      await match.route.view(parsed.params, match.parts[1]);
      if (seq !== state.renderSeq) return;
    } catch (error) {
      if (seq !== state.renderSeq) return;
      setView('<div class="container">' + errorBlock(error) + '</div>');
    }
  }

  /* --------------------------- acciones globales --------------------------- */

  function findStore(id) {
    const stores = state.adminStores || [];
    const found = stores.find(function (store) { return Number(store.id) === Number(id); });
    if (found) return found;
    if (state.currentStore && Number(state.currentStore.id) === Number(id)) return state.currentStore;
    return null;
  }

  document.addEventListener('click', function (event) {
    const writeReview = event.target.closest('[data-review-write]');
    if (writeReview) {
      event.preventDefault();
      openReviewModal(state.reviewProduct);
      return;
    }
    const jumpReviews = event.target.closest('[data-review-jump]');
    if (jumpReviews) {
      event.preventDefault();
      const section = document.getElementById('resenas');
      if (section) section.scrollIntoView({ behavior: 'smooth', block: 'start' });
      return;
    }
    const allReviews = event.target.closest('[data-review-all]');
    if (allReviews) {
      event.preventDefault();
      if (state.reviewProduct) openAllReviews(state.reviewProduct.id);
      return;
    }
    const reviewPhoto = event.target.closest('[data-review-photo]');
    if (reviewPhoto) {
      event.preventDefault();
      openReviewPhoto(reviewPhoto.getAttribute('data-review-photo'), reviewPhoto.getAttribute('data-review-photo-alt'));
      return;
    }
  });

  document.addEventListener('click', function (event) {
    if (event.target.closest('[data-modal-close]')) stopA11ySpeech();
    const trigger = event.target.closest('[data-action]');
    if (!trigger) return;
    const action = trigger.getAttribute('data-action');
    const id = Number(trigger.getAttribute('data-id') || 0);

    if (action === 'open-a11y') { openA11y(); return; }

    if (action === 'a11y-set') {
      const setting = trigger.getAttribute('data-setting');
      const value = trigger.getAttribute('data-value');
      setA11y(setting, value);
      const group = trigger.closest('.a11y-options');
      if (group) {
        group.querySelectorAll('[data-action="a11y-set"]').forEach(function (button) {
          button.setAttribute('aria-pressed', button === trigger ? 'true' : 'false');
        });
      }
      return;
    }

    if (action === 'a11y-reset') {
      applyA11y({ text: 'normal', contrast: 'normal', spacing: 'normal', motion: 'normal' });
      const settings = readA11y();
      document.querySelectorAll('[data-action="a11y-set"]').forEach(function (button) {
        const setting = button.getAttribute('data-setting');
        const value = button.getAttribute('data-value');
        button.setAttribute('aria-pressed', settings[setting] === value ? 'true' : 'false');
      });
      UI.toast('Accesibilidad restablecida.', 'info');
      return;
    }

    if (action === 'a11y-speak') { toggleA11ySpeech(); return; }
    if (action === 'a11y-close') { stopA11ySpeech(); UI.closeModal(); return; }

    if (action === 'open-cart') {
      if (isCartOpen()) closeCart(true);
      else openCart();
      return;
    }
    if (action === 'close-cart') { closeCart(true); return; }

    if (action === 'add') {
      const product = state.productIndex[id];
      if (product) {
        if ((product.sizes && product.sizes.length) || (product.colors && product.colors.length)) {
          UI.toast('Elegí talle y color en la ficha del producto.', 'info');
          navigate('/producto/' + product.id);
          return;
        }
        addToCart(product, 1);
      }
      return;
    }

    if (action === 'cart-plus' || action === 'cart-minus' || action === 'cart-remove') {
      const key = trigger.getAttribute('data-key') || '';
      const item = state.cart.find(function (entry) { return entry.key === key; });
      if (!item) return;
      if (action === 'cart-remove') removeFromCart(key);
      else setCartQty(key, item.qty + (action === 'cart-plus' ? 1 : -1));
      renderCartDrawer();
      if (queryFromHash().path.indexOf('/carrito') === 0) renderRoute();
      return;
    }

    if (action === 'logout') { logout(); return; }
    if (action === 'retry') { renderRoute(); return; }
    if (action === 'pay-order') {
      startOrderPayment(trigger.getAttribute('data-code'), trigger.getAttribute('data-email'), trigger);
      return;
    }
    if (action === 'new-store') { openStoreModal(); return; }
    if (action === 'new-category') { openCategoryModal(); return; }

    if (action === 'delete-category') {
      const category = (state.adminCategories || []).find(function (item) { return Number(item.id) === id; });
      if (!category) return;
      UI.confirm({
        title: 'Eliminar categoría',
        text: 'Se va a borrar "' + category.name + '" de las categorías. No se puede deshacer.',
        confirmLabel: 'Eliminar',
        danger: true
      }).then(function (ok) {
        if (!ok) return;
        Api.deleteCategory(id).then(function () {
          invalidateMeta();
          UI.toast('Categoría eliminada.', 'success');
          renderRoute();
        }).catch(function (error) { UI.toast(error.message, 'error'); });
      });
      return;
    }

    if (action === 'edit-store') {
      const store = findStore(id);
      if (store) openStoreModal(store);
      else UI.toast('No encontramos esa tienda. Recargá el panel.', 'error');
      return;
    }

    if (action === 'import-products') {
      openImportProducts(Number(trigger.getAttribute('data-store') || 0));
      return;
    }

    if (action === 'new-product') {
      const storeId = Number(trigger.getAttribute('data-store') || 0);
      const store = findStore(storeId) || (state.adminStores || [])[0];
      openProductModal(store);
      return;
    }

    if (action === 'edit-product') {
      const product = (state.adminProducts || []).find(function (item) { return Number(item.id) === id; });
      if (!product) return;
      const store = findStore(product.storeId);
      openProductModal(store, product);
      return;
    }

    if (action === 'toggle-product') {
      const product = (state.adminProducts || []).find(function (item) { return Number(item.id) === id; });
      if (!product) return;
      const nextStatus = product.status === 'activo' ? 'pausado' : 'activo';
      const data = new FormData();
      data.append('status', nextStatus);
      trigger.disabled = true;
      Api.updateProduct(id, data).then(function () {
        invalidateMeta();
        UI.toast(nextStatus === 'activo' ? 'Producto activo de nuevo.' : 'Producto pausado.', 'success');
        renderRoute();
      }).catch(function (error) {
        trigger.disabled = false;
        UI.toast(error.message, 'error');
      });
      return;
    }

    if (action === 'delete-product') {
      const product = (state.adminProducts || []).find(function (item) { return Number(item.id) === id; });
      if (!product) return;
      UI.confirm({
        title: 'Eliminar producto',
        text: 'Se va a borrar "' + product.name + '" del catálogo. No se puede deshacer.',
        confirmLabel: 'Eliminar',
        danger: true
      }).then(function (ok) {
        if (!ok) return;
        Api.deleteProduct(id).then(function () {
          invalidateMeta();
          UI.toast('Producto eliminado.', 'success');
          renderRoute();
        }).catch(function (error) { UI.toast(error.message, 'error'); });
      });
      return;
    }

    if (action === 'delete-store') {
      const store = findStore(id);
      if (!store) return;
      UI.confirm({
        title: 'Eliminar tienda',
        text: 'Se va a borrar "' + store.name + '" junto con sus productos y pedidos. No se puede deshacer.',
        confirmLabel: 'Eliminar tienda',
        danger: true
      }).then(function (ok) {
        if (!ok) return;
        Api.deleteStore(id).then(function () {
          invalidateMeta();
          UI.toast('Tienda eliminada.', 'success');
          navigate('/admin?tab=tiendas');
        }).catch(function (error) { UI.toast(error.message, 'error'); });
      });
      return;
    }

    if (action === 'import-floret') {
      const original = trigger.textContent;
      trigger.disabled = true;
      trigger.textContent = 'Importando…';
      Api.importFloret().then(function (data) {
        const result = (data && data.result) || {};
        if (result.imported) UI.toast('Se importaron ' + result.imported + ' productos de Floret.', 'success');
        else if (result.alreadyImported) UI.toast('El catálogo de Floret ya estaba importado.', 'info');
        else if (result.ignored) UI.toast('Floret no tiene productos para importar.', 'info');
        else UI.toast('No había productos nuevos para traer.', 'info');
        invalidateMeta();
        renderRoute();
      }).catch(function (error) {
        trigger.disabled = false;
        trigger.textContent = original;
        UI.toast(error.message, 'error');
      });
      return;
    }

    if (action === 'toggle-admin') {
      const nextAdmin = trigger.getAttribute('data-admin') !== 'true';
      const username = String(trigger.closest('.admin-row') ? trigger.closest('.admin-row').querySelector('b').textContent : 'esta cuenta');
      UI.confirm({
        title: nextAdmin ? 'Dar acceso de admin' : 'Quitar acceso de admin',
        text: nextAdmin
          ? username + ' va a poder entrar al panel y cargar tiendas y productos.'
          : username + ' ya no va a poder entrar al panel.',
        confirmLabel: nextAdmin ? 'Dar acceso' : 'Quitar acceso',
        danger: !nextAdmin
      }).then(function (ok) {
        if (!ok) return;
        Api.setAdmin(id, nextAdmin).then(function () {
          UI.toast(nextAdmin ? 'Permiso de administración otorgado.' : 'Permiso de administración retirado.', 'success');
          renderRoute();
        }).catch(function (error) { UI.toast(error.message, 'error'); });
      });
      return;
    }
  });

  document.addEventListener('change', function (event) {
    const select = event.target.closest('[data-action="order-status"]');
    if (!select) return;
    const id = Number(select.getAttribute('data-id'));
    const status = select.value;
    select.disabled = true;
    Api.updateOrderStatus(id, status).then(function () {
      invalidateMeta();
      UI.toast('Pedido marcado como ' + status + '.', 'success');
      renderRoute();
    }).catch(function (error) {
      select.disabled = false;
      UI.toast(error.message, 'error');
    });
  });

  /* --------------------------------- init ---------------------------------- */

  async function refreshStatus() {
    const dot = document.getElementById('apiDot');
    const label = document.getElementById('apiStatus');
    if (!dot || !label) return;
    try {
      await Api.health();
      dot.className = 'dot ok';
      label.textContent = 'Servidor en línea';
    } catch (error) {
      dot.className = 'dot bad';
      label.textContent = 'Sin conexión con el servidor';
    }
  }

  function init() {
    updateCartBadge();
    updateAccount();

    const ticker = document.getElementById('tickerTrack');
    if (ticker) ticker.innerHTML = ticker.innerHTML + ticker.innerHTML;

    const menuBtn = document.getElementById('menuBtn');
    const head = document.getElementById('siteHead');
    if (menuBtn && head) {
      menuBtn.addEventListener('click', function () {
        const open = head.classList.toggle('nav-open');
        menuBtn.setAttribute('aria-expanded', String(open));
      });
    }

    const headSearch = document.getElementById('headSearch');
    if (headSearch) {
      headSearch.addEventListener('submit', function (event) {
        event.preventDefault();
        const input = headSearch.querySelector('input');
        const value = input.value.trim();
        navigate('/catalogo' + (value ? '?q=' + encodeURIComponent(value) : ''));
        input.blur();
      });
    }

    document.addEventListener('click', function (event) {
      if (head && !head.contains(event.target)) closeNav();
      if (event.target.closest('#headNav a')) closeNav();
    });

    window.addEventListener('hashchange', function () {
      stopA11ySpeech();
      closeCart(false);
      renderRoute();
    });
    document.addEventListener('keydown', function (event) {
      if (event.key === 'Escape') stopA11ySpeech();
      if (!isCartOpen()) return;
      if (event.key === 'Escape') {
        event.preventDefault();
        closeCart(true);
        return;
      }
      if (event.key !== 'Tab') return;
      const drawer = document.getElementById('cartDrawer');
      const focusables = drawer ? Array.prototype.slice.call(drawer.querySelectorAll('a[href], button:not([disabled]), input, select, textarea, [tabindex]:not([tabindex="-1"])')) : [];
      if (!focusables.length) return;
      const first = focusables[0];
      const last = focusables[focusables.length - 1];
      if (event.shiftKey && document.activeElement === first) { event.preventDefault(); last.focus(); }
      else if (!event.shiftKey && document.activeElement === last) { event.preventDefault(); first.focus(); }
    });
    renderRoute();
    handlePaymentReturn();
    refreshStatus();
    getMeta().catch(function () {});
    ensureAdmin().catch(function () {});
  }

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init);
  else init();
})();
