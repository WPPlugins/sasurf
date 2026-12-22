/**
 * Sasurf KYC — script front WooCommerce.
 *
 * Miroir fidèle du checkout.js du module PrestaShop :
 *  - lit la config exposée via wp_localize_script (window.sasurfKycFrontendConfig) ;
 *  - injecte le SDK Sasurf (https://apps.sasurf.com/sdk.js) ;
 *  - configure window.KYCConfig + le conteneur du bouton ;
 *  - écoute KYCValidationEvent puis enregistre la vérification "pending" ;
 *  - sonde le statut (action "state") jusqu'à confirmation par le webhook backend.
 *
 * Différence avec PrestaShop : l'endpoint statut est une route REST WordPress
 * qui attend du JSON (et non de l'x-www-form-urlencoded).
 */
(function () {
  'use strict';

  var config = window.sasurfKycFrontendConfig || {};

  // Déjà vérifié : rien à afficher.
  if (String(config.sasurfKycVerified || '') === '1' || config.sasurfKycVerified === true) {
    return;
  }

  var sdkUrl = config.sasurfKycSdkUrl;
  var appUrl = config.sasurfKycAppUrl;
  var apiKey = config.sasurfKycApiKey;
  var externalUserId = config.sasurfKycExternalUserId;
  var statusUrl = config.sasurfKycStatusUrl;
  // Textes acheteur, dans la langue du site (fournis par le PHP).
  var strings = config.sasurfKycStrings || {};
  var t = function (key, fallback) {
    return strings[key] || fallback;
  };
  var buttonText = config.sasurfKycButtonText || t('button', 'Verify my age');
  var initialStatus = config.sasurfKycStatus || 'not_started';

  var showCart = config.sasurfKycShowCart !== false && String(config.sasurfKycShowCart) !== '0';
  var showCheckout = config.sasurfKycShowCheckout !== false && String(config.sasurfKycShowCheckout) !== '0';
  var showLogin = config.sasurfKycShowLogin !== false && String(config.sasurfKycShowLogin) !== '0';
  var showSignup = config.sasurfKycShowSignup !== false && String(config.sasurfKycShowSignup) !== '0';

  if (!sdkUrl || !appUrl || !apiKey || !externalUserId || !statusUrl) {
    try {
      console.warn('[SasurfKYC] Missing frontend config', {
        hasSdkUrl: !!sdkUrl,
        hasAppUrl: !!appUrl,
        hasApiKey: !!apiKey,
        hasExternalUserId: !!externalUserId,
        hasStatusUrl: !!statusUrl
      });
    } catch (error) {}
    return;
  }

  var hasNode = function (selector) {
    return Boolean(document.querySelector(selector));
  };
  var pageText = (
    (document.title || '') + ' ' + (document.body ? document.body.innerText.slice(0, 2000) : '')
  ).toLowerCase();
  var path = window.location.pathname.toLowerCase();
  var search = window.location.search.toLowerCase();

  // Type de page. WooCommerce le donne pour le panier et la commande ; c'est la
  // seule source fiable, car l'adresse est traduite (/panier/, /commander/) et le
  // panier en blocs n'a pas les classes du panier classique. Sinon, on le déduit
  // de la page (formulaires de connexion et d'inscription).
  var serverPageType = String(config.sasurfKycPageType || '');
  var pageType = (function () {
    if (serverPageType === 'cart' || serverPageType === 'checkout') {
      return serverPageType;
    }

    if (
      hasNode('form.checkout') ||
      hasNode('#payment') ||
      hasNode('.woocommerce-checkout') ||
      path.indexOf('checkout') !== -1
    ) {
      return 'checkout';
    }

    if (
      hasNode('.woocommerce-cart-form') ||
      hasNode('.cart_totals') ||
      path.indexOf('cart') !== -1
    ) {
      return 'cart';
    }

    if (
      hasNode('.woocommerce-form-register') ||
      hasNode('form.register') ||
      path.indexOf('register') !== -1 ||
      search.indexOf('action=register') !== -1 ||
      pageText.indexOf('create an account') !== -1 ||
      pageText.indexOf('register') !== -1
    ) {
      return 'signup';
    }

    if (
      hasNode('.woocommerce-form-login') ||
      hasNode('form.login') ||
      path.indexOf('my-account') !== -1 ||
      path.indexOf('login') !== -1 ||
      pageText.indexOf('log in to your account') !== -1 ||
      pageText.indexOf('sign in') !== -1
    ) {
      return 'login';
    }

    return 'other';
  })();

  var allowedPage =
    (pageType === 'cart' && showCart) ||
    (pageType === 'checkout' && showCheckout) ||
    (pageType === 'login' && showLogin) ||
    (pageType === 'signup' && showSignup);

  // Appel JSON à l'endpoint de statut (actions pending / state).
  var sendStatus = function (body) {
    var headers = { 'Content-Type': 'application/json' };
    // Client CONNECTÉ : sans ce jeton, WordPress ignore le cookie de session sur
    // l'API REST et traite l'appel comme celui d'un visiteur anonyme. La
    // vérification était alors enregistrée au nom d'un invité, et le client
    // connecté n'était jamais débloqué.
    if (config.sasurfKycRestNonce) {
      headers['X-WP-Nonce'] = config.sasurfKycRestNonce;
    }
    return fetch(statusUrl, {
      method: 'POST',
      credentials: 'same-origin',
      headers: headers,
      body: JSON.stringify(body)
    });
  };

  if (!allowedPage) {
    return;
  }

  // Recherche d'un point d'ancrage pour injecter le bloc si le serveur ne l'a
  // pas déjà rendu (selon le thème / la version de WooCommerce).
  var findMountTarget = function () {
    var authSelectors = [
      '.woocommerce-form-login',
      '.woocommerce-form-register',
      'form.login',
      'form.register',
      '.woocommerce-account'
    ];
    var checkoutSelectors = [
      '#payment',
      'form.checkout',
      '.woocommerce-checkout-review-order',
      '#order_review'
    ];
    var cartSelectors = [
      '.cart_totals',
      '.woocommerce-cart-form',
      '.cart-collaterals'
    ];
    var fallbackSelectors = ['.woocommerce', '#content', 'main', 'body'];

    var selectors =
      pageType === 'login' || pageType === 'signup'
        ? authSelectors.concat(fallbackSelectors)
        : pageType === 'checkout'
          ? checkoutSelectors.concat(fallbackSelectors)
          : pageType === 'cart'
            ? cartSelectors.concat(fallbackSelectors)
            : fallbackSelectors;

    for (var i = 0; i < selectors.length; i++) {
      var node = document.querySelector(selectors[i]);
      if (node) {
        return node;
      }
    }

    return document.body;
  };

  // Panier / commande « en blocs » : WooCommerce les dessine dans le navigateur
  // et réécrit leur contenu. Notre bloc se place donc JUSTE AVANT, jamais dedans.
  var findBlockPage = function () {
    var blockSelectors =
      pageType === 'cart'
        ? ['.wp-block-woocommerce-cart', '.wc-block-cart']
        : pageType === 'checkout'
          ? ['.wp-block-woocommerce-checkout', '.wc-block-checkout']
          : [];
    for (var i = 0; i < blockSelectors.length; i++) {
      var node = document.querySelector(blockSelectors[i]);
      if (node && node.parentNode) {
        return node;
      }
    }
    return null;
  };

  // Crée le bloc age-gate s'il n'a pas été rendu côté serveur.
  var ensureRoot = function () {
    var root = document.getElementById('sasurf-kyc-age-gate');
    if (root) {
      return root;
    }

    root = document.createElement('div');
    root.id = 'sasurf-kyc-age-gate';
    root.className = 'sasurf-kyc-age-gate';
    root.setAttribute('style', [
      'margin:16px 0',
      'padding:16px',
      'border:1px solid #f0c36d',
      'border-radius:8px',
      'background:#fff8e5',
      'color:#222'
    ].join(';'));

    root.innerHTML = [
      '<div id="sasurf-kyc-alert" style="font-weight:700;margin-bottom:10px;">',
      '<strong>', t('requiredTitle', 'Age verification required.'), '</strong> ',
      t('requiredText', 'Verify your age to unlock payment.'),
      '</div>',
      '<div id="sasurf-kyc-button-container"></div>',
      '<div id="sasurf-kyc-status" style="margin-top:8px;font-size:13px;color:#666;">',
      initialStatus === 'pending'
        ? t('pending', 'Verification in progress, waiting for confirmation…')
        : t('hint', 'Click the button above to confirm you are 18 or older.'),
      '</div>'
    ].join('');

    var blockPage = findBlockPage();
    if (blockPage) {
      blockPage.parentNode.insertBefore(root, blockPage);
      return root;
    }

    var target = findMountTarget();
    if (target.firstChild) {
      target.insertBefore(root, target.firstChild);
    } else {
      target.appendChild(root);
    }

    return root;
  };

  var root = ensureRoot();

  // Tant que l'âge n'est pas vérifié, les moyens de paiement sont masqués et le
  // checkout en blocs affiche « There are no payment methods available. This may
  // be an error on our side… » : faux et inquiétant. Notre bloc explique déjà
  // pourquoi, on masque donc ce message (et seulement lui).
  var hideNoPaymentNotice = document.createElement('style');
  hideNoPaymentNotice.textContent =
    '.wc-block-checkout__no-payment-methods-notice{display:none!important}';
  document.head.appendChild(hideNoPaymentNotice);

  var buttonContainer = root.querySelector('#sasurf-kyc-button-container');
  var statusNode = root.querySelector('#sasurf-kyc-status');

  if (!buttonContainer || !statusNode) {
    return;
  }

  var pollingTimer = null;

  var updateStatus = function (message) {
    statusNode.textContent = message;
  };

  // Sondage du statut serveur jusqu'à confirmation par le webhook.
  var pollStatus = function () {
    return sendStatus({ action: 'state' })
      .then(function (response) {
        return response.json();
      })
      .then(function (data) {
        if (data && data.verified) {
          updateStatus(t('complete', 'Age verified. Reloading…'));
          window.clearInterval(pollingTimer);
          window.location.reload();
          return;
        }

        if (data && data.status === 'pending') {
          updateStatus(t('received', 'Verification received, confirming…'));
        }
      })
      .catch(function () {
        updateStatus(t('pending', 'Verification in progress, waiting for confirmation…'));
      });
  };

  var startPolling = function () {
    if (pollingTimer) {
      return;
    }

    pollStatus();
    pollingTimer = window.setInterval(pollStatus, 2500);
  };

  // Le SDK Sasurf émet KYCValidationEvent à la fin du flux : on enregistre la
  // vérification "pending" côté serveur puis on démarre le sondage.
  window.addEventListener('KYCValidationEvent', function (event) {
    var detail = event.detail || {};

    if (!detail.uid || !detail.key) {
      return;
    }

    updateStatus(t('received', 'Verification received, confirming…'));

    sendStatus({ action: 'pending', uid: detail.uid, key: detail.key })
      .then(function (response) {
        return response.json();
      })
      .then(function (payload) {
        if (!payload || !payload.ok) {
          updateStatus(t('persistError', 'Could not save the verification yet. Please try again.'));
        }
      })
      .catch(function () {
        updateStatus(t('persistError', 'Could not save the verification yet. Please try again.'));
      });

    startPolling();
  });

  // Contrat d'initialisation du SDK (identique au module PrestaShop).
  window.KYCConfig = {
    token: apiKey,
    externalUserId: externalUserId,
    delayInHours: 8760,
    appUrl: appUrl,
    targetContainer: '#sasurf-kyc-button-container',
    buttonText: buttonText,
    buttonTextVerified: t('buttonVerified', 'Verified'),
    buttonTextLoading: t('buttonLoading', 'Opening…'),
    buttonStyles: {
      backgroundColor: '#0f766e',
      fontWeight: '700',
      color: '#FFFFFF',
      padding: '12px 18px',
      border: 'none',
      borderRadius: '8px',
      cursor: 'pointer'
    }
  };

  // Injection du SDK.
  var sdkScript = document.createElement('script');
  sdkScript.src = sdkUrl;
  sdkScript.async = true;
  sdkScript.onload = function () {
    if (initialStatus === 'pending') {
      startPolling();
    }
  };
  sdkScript.onerror = function () {
    updateStatus(t('sdkError', 'The verification service is unavailable. Please try again shortly.'));
  };

  document.head.appendChild(sdkScript);
})();
