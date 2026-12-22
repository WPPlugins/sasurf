<?php
/**
 * Plugin Name:       SASURF
 * Plugin URI:        https://partners.kyc.m3.games
 * Description:       Identity and age verification for WooCommerce: buyers verify with SASURF (live selfie, ID document, face match, depending on your level) before they can pay.
 * Version:           0.1.15
 * Author:            SASURF
 * License:           GPL-2.0-or-later
 * License URI:       https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain:       sasurf
 * Requires at least: 5.6
 * Requires PHP:      7.2
 * Requires Plugins:  woocommerce
 * WC requires at least: 5.0
 * WC tested up to:   11.3
 *
 * Ce plugin est le pendant WooCommerce du module PrestaShop "sasurfkyc".
 * Il respecte le MÊME contrat de configuration (config-preload.json), le MÊME
 * mécanisme d'auto-enregistrement de webhook auprès du backend Sasurf, et la
 * MÊME vérification de signature HMAC-SHA256 (header X-KYC-Signature), afin que
 * le backend SASURF puisse pré-configurer les deux modules de façon identique.
 */

// Sécurité : empêche tout accès direct au fichier hors du contexte WordPress.
if (!defined('ABSPATH')) {
    exit;
}

if (!class_exists('Sasurf_Kyc_Plugin')) {

    /**
     * Classe principale du plugin Sasurf KYC pour WooCommerce.
     *
     * Singleton : une seule instance est créée puis branchée sur les hooks
     * WordPress / WooCommerce.
     */
    final class Sasurf_Kyc_Plugin
    {
        /**
         * Clés d'options (stockées dans wp_options).
         * Elles reprennent À L'IDENTIQUE les noms du module PrestaShop pour que
         * le backend Sasurf puisse pré-remplir les deux modules de la même façon.
         */
        const CONFIG_API_KEY        = 'SASURF_KYC_API_KEY';
        const CONFIG_APP_URL        = 'SASURF_KYC_APP_URL';
        const CONFIG_SDK_URL        = 'SASURF_KYC_SDK_URL';
        const CONFIG_API_URL        = 'SASURF_KYC_API_URL';
        const CONFIG_WEBHOOK_SECRET = 'SASURF_KYC_WEBHOOK_SECRET';
        const CONFIG_VALIDITY_DAYS  = 'SASURF_KYC_VALIDITY_DAYS';
        const CONFIG_BUTTON_TEXT    = 'SASURF_KYC_BUTTON_TEXT';
        const CONFIG_ENABLED        = 'SASURF_KYC_ENABLED';
        const CONFIG_TRIGGER_MODE   = 'SASURF_KYC_TRIGGER_MODE';
        const CONFIG_CATEGORY_IDS   = 'SASURF_KYC_CATEGORY_IDS';
        const CONFIG_SHOW_CART      = 'SASURF_KYC_SHOW_CART';
        const CONFIG_SHOW_CHECKOUT  = 'SASURF_KYC_SHOW_CHECKOUT';
        const CONFIG_SHOW_LOGIN     = 'SASURF_KYC_SHOW_LOGIN';
        const CONFIG_SHOW_SIGNUP    = 'SASURF_KYC_SHOW_SIGNUP';
        /** Secret propre à la boutique : signe les externalUserId qu'elle émet. */
        const CONFIG_ID_SECRET      = 'SASURF_KYC_ID_SECRET';

        /** Résultats possibles de l'auto-enregistrement du webhook. */
        const WEBHOOK_REGISTERED = 'registered';
        const WEBHOOK_ALREADY    = 'already_registered';
        const WEBHOOK_CONFLICT   = 'conflict';
        const WEBHOOK_FAILED     = 'failed';

        /** Anti-rejeu : écart maximal (secondes) de l'horodatage signé d'un webhook. */
        const WEBHOOK_TOLERANCE_SECONDS = 600;
        /** Durée de conservation (jours) des identifiants d'événements traités. */
        const EVENT_RETENTION_DAYS = 2;

        /** Journal : tailles maximales et conservation. */
        const LOG_CONTEXT_MAX_CHARS = 4000;
        const LOG_RETENTION_DAYS    = 30;
        const LOG_MAX_ROWS          = 5000;

        /**
         * Longest accepted verification key. A key is ~37,000 characters in
         * production (measured 2026-11-23); the bound is what the TEXT column holds.
         */
        const VERIFICATION_KEY_MAX_CHARS = 65000;

        /**
         * URLs par défaut : celles de la plateforme SASURF en service. Une
         * installation depuis WordPress.org n'a pas de config-preload.json, elle
         * fonctionne donc avec ces valeurs (les anciennes adresses sasurf.com ne
         * répondent plus).
         */
        const DEFAULT_APP_URL = 'https://app.kyc.m3.games';
        const DEFAULT_API_URL = 'https://api.kyc.m3.games';
        const DEFAULT_SDK_URL = 'https://app.kyc.m3.games/sdk.js';

        /** Console partenaire : création du compte et de la clé API. */
        const PARTNER_CONSOLE_URL = 'https://partners.kyc.m3.games';

        /** Statuts internes d'une vérification. */
        const STATUS_PENDING  = 'pending';
        const STATUS_VERIFIED = 'verified';

        /**
         * Niveau Sasurf minimal pour un contrôle d'âge (1 = selfie). Le niveau 0
         * n'examine rien et répond quand même « vérifié » : accepté, il laissait
         * un mineur débloquer la commande quand l'application du marchand est
         * restée sur « choix utilisateur ».
         */
        const MIN_AGE_LEVEL   = 1;

        /** Espace de noms REST + version (endpoints webhook/status). */
        const REST_NAMESPACE = 'sasurfkyc/v1';

        /**
         * Version du schéma SQL. À incrémenter à chaque changement de table :
         * WordPress ne rejoue PAS le hook d'activation lors d'une mise à jour du
         * plugin, la migration passe donc par maybe_upgrade_database().
         * 2 : verification_key en TEXT (la clé dépasse largement 191 caractères).
         * 3 : libellé du bouton figé par les anciennes versions remis à vide.
         * 4 : table des événements webhook déjà traités (anti-rejeu) + secret de
         *     signature des externalUserId.
         */
        const DB_VERSION        = '4';

        /** Identique à l'en-tête « Version: » (vérifié par les tests backend). */
        const VERSION           = '0.1.15';
        const OPTION_DB_VERSION = 'sasurfkyc_db_version';

        /** Nom du cookie utilisé pour identifier un visiteur non connecté. */
        const VISITOR_COOKIE = 'sasurf_kyc_visitor';

        /** @var Sasurf_Kyc_Plugin|null Instance unique. */
        private static $instance = null;

        /** @var string Chemin absolu du fichier principal du plugin. */
        private $plugin_file;

        /**
         * Renvoie (et crée au besoin) l'instance unique du plugin.
         *
         * @param string $plugin_file Chemin du fichier principal.
         * @return Sasurf_Kyc_Plugin
         */
        public static function instance($plugin_file = '')
        {
            if (null === self::$instance) {
                self::$instance = new self($plugin_file);
            }

            return self::$instance;
        }

        /**
         * Constructeur privé : branche tous les hooks.
         *
         * @param string $plugin_file Chemin du fichier principal.
         */
        private function __construct($plugin_file)
        {
            $this->plugin_file = $plugin_file;

            // --- Activation / désactivation -----------------------------------
            // Lecture de config-preload.json + auto-enregistrement webhook.
            register_activation_hook($plugin_file, array($this, 'on_activate'));
            register_deactivation_hook($plugin_file, array($this, 'on_deactivate'));
            add_action('init', array($this, 'maybe_upgrade_database'));

            // --- Compatibilité déclarée à WooCommerce --------------------------
            // Sans elle, WooCommerce affiche « extensions incompatibles » dans
            // l'administration dès que le stockage HPOS ou les blocs sont actifs.
            add_action('before_woocommerce_init', array($this, 'declare_woocommerce_compatibility'));

            // --- Endpoints REST (webhook entrant + statut côté front) ----------
            add_action('rest_api_init', array($this, 'register_rest_routes'));

            // --- Chargement du SDK et de la config front -----------------------
            add_action('wp_enqueue_scripts', array($this, 'enqueue_frontend_assets'));

            // --- Affichage du bloc de vérification (age-gate) ------------------
            // Panier : sous le récapitulatif du panier.
            add_action('woocommerce_after_cart_totals', array($this, 'maybe_render_cart_block'));
            // Checkout : juste avant la section paiement.
            add_action('woocommerce_review_order_before_payment', array($this, 'maybe_render_checkout_block'));
            // Login / inscription : après le formulaire correspondant.
            add_action('woocommerce_login_form_end', array($this, 'maybe_render_login_block'));
            add_action('woocommerce_register_form_end', array($this, 'maybe_render_signup_block'));

            // --- Blocage de la commande tant que non vérifié -------------------
            // Équivalent de actionValidateOrderBefore (PrestaShop).
            add_action('woocommerce_checkout_process', array($this, 'enforce_verification_on_checkout'));
            // Paiement en blocs / Store API : « woocommerce_checkout_process »
            // n'y est jamais déclenché, la commande passait sans contrôle serveur.
            add_action('woocommerce_store_api_checkout_update_order_from_request', array($this, 'enforce_verification_on_store_api'), 10, 2);
            // Ce hook passe APRÈS le contrôle du moyen de paiement : comme on les
            // masque tous, l'acheteur lisait « Aucun moyen de paiement fourni ».
            // On refuse donc la requête avant, avec le vrai motif.
            add_filter('rest_request_before_callbacks', array($this, 'refuse_unverified_store_checkout'), 10, 3);
            // Masque les moyens de paiement tant que non vérifié
            // (équivalent de actionPresentPaymentOptions).
            add_filter('woocommerce_available_payment_gateways', array($this, 'maybe_hide_payment_gateways'));
            // Paiement classique sans moyen de paiement : on explique pourquoi.
            add_filter('woocommerce_no_available_payment_methods_message', array($this, 'no_payment_methods_message'));

            // --- Administration (réglages du plugin) ---------------------------
            add_action('admin_menu', array($this, 'register_admin_menu'));
            add_action('admin_init', array($this, 'handle_admin_settings_save'));

            // Lien "Réglages" depuis la liste des extensions.
            add_filter('plugin_action_links_' . plugin_basename($plugin_file), array($this, 'add_settings_link'));
        }

        // =====================================================================
        // ACTIVATION / DÉSACTIVATION
        // =====================================================================

        /**
         * Déclare le plugin compatible avec le stockage des commandes HPOS et
         * avec le panier / la commande en blocs. Le plugin ne lit ni n'écrit les
         * commandes en base (il ne fait que refuser leur création), et il affiche
         * son bloc de vérification sur les pages en blocs comme sur les classiques.
         */
        public function declare_woocommerce_compatibility()
        {
            if (!class_exists('\\Automattic\\WooCommerce\\Utilities\\FeaturesUtil')) {
                return;
            }
            foreach (array('custom_order_tables', 'cart_checkout_blocks') as $feature) {
                \Automattic\WooCommerce\Utilities\FeaturesUtil::declare_compatibility($feature, $this->plugin_file, true);
            }
        }

        /**
         * Hook d'activation : crée les tables, lit config-preload.json, applique
         * la configuration par défaut et tente l'auto-enregistrement du webhook.
         */
        public function on_activate()
        {
            $this->install_database();
            $this->install_configuration();

            // Force le rafraîchissement des règles de réécriture pour exposer
            // immédiatement les routes REST.
            flush_rewrite_rules();
        }

        /**
         * Hook de désactivation : on se contente de purger les règles de
         * réécriture. On NE supprime PAS les tables ni la configuration pour ne
         * rien détruire des vérifications déjà enregistrées.
         */
        public function on_deactivate()
        {
            flush_rewrite_rules();
        }

        /**
         * Crée (si besoin) les tables SQL : vérifications + journal.
         * Miroir de installDatabase() côté PrestaShop.
         */
        public function install_database()
        {
            global $wpdb;

            $charset_collate = $wpdb->get_charset_collate();
            $table_verif     = $this->verification_table();
            $table_log       = $this->log_table();

            require_once ABSPATH . 'wp-admin/includes/upgrade.php';

            $sql_verif = "CREATE TABLE {$table_verif} (
                id_sasurf_kyc_verification BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
                id_blog BIGINT UNSIGNED NOT NULL DEFAULT 0,
                id_cart VARCHAR(191) DEFAULT NULL,
                id_customer BIGINT UNSIGNED DEFAULT NULL,
                external_user_id VARCHAR(191) DEFAULT NULL,
                verification_uid VARCHAR(191) DEFAULT NULL,
                verification_key TEXT DEFAULT NULL,
                status VARCHAR(32) NOT NULL,
                requested_level INT DEFAULT NULL,
                achieved_level INT DEFAULT NULL,
                verified_at DATETIME DEFAULT NULL,
                valid_until DATETIME DEFAULT NULL,
                payload_json LONGTEXT DEFAULT NULL,
                created_at DATETIME NOT NULL,
                updated_at DATETIME NOT NULL,
                PRIMARY KEY  (id_sasurf_kyc_verification),
                KEY idx_customer_valid (id_customer, valid_until),
                KEY idx_cart_status (id_cart, status),
                KEY idx_verification_uid (verification_uid),
                KEY idx_external_user_id (external_user_id)
            ) {$charset_collate};";

            $sql_log = "CREATE TABLE {$table_log} (
                id_sasurf_kyc_log BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
                level VARCHAR(32) NOT NULL,
                message VARCHAR(255) NOT NULL,
                context_json LONGTEXT DEFAULT NULL,
                created_at DATETIME NOT NULL,
                PRIMARY KEY  (id_sasurf_kyc_log),
                KEY idx_created_at (created_at)
            ) {$charset_collate};";

            // Identifiants (hachés) des événements webhook déjà traités : un même
            // événement rejoué n'est appliqué qu'une fois.
            $table_event = $this->event_table();
            $sql_event   = "CREATE TABLE {$table_event} (
                event_hash CHAR(64) NOT NULL,
                created_at DATETIME NOT NULL,
                PRIMARY KEY  (event_hash),
                KEY idx_created_at (created_at)
            ) {$charset_collate};";

            // dbDelta gère création ET mise à jour de schéma de façon idempotente.
            dbDelta($sql_verif);
            dbDelta($sql_log);
            dbDelta($sql_event);
            // Secret de signature des externalUserId : créé une fois pour toutes.
            $this->id_secret();
            update_option(self::OPTION_DB_VERSION, self::DB_VERSION);
        }

        /**
         * Migration après une mise à jour du plugin (sans réactivation).
         */
        public function maybe_upgrade_database()
        {
            if (get_option(self::OPTION_DB_VERSION) !== self::DB_VERSION) {
                // Les anciennes versions enregistraient un libellé figé (anglais,
                // ou français injecté par la console). Vide = texte dans la langue
                // du site. Un libellé personnalisé par le marchand est gardé.
                $stock = array('Verify age before payment', 'Vérifier mon âge avant paiement');
                if (in_array((string) get_option(self::CONFIG_BUTTON_TEXT), $stock, true)) {
                    update_option(self::CONFIG_BUTTON_TEXT, '');
                }
                $this->install_database();
            }
        }

        /**
         * Applique la configuration par défaut, éventuellement surchargée par le
         * fichier config-preload.json embarqué dans le ZIP (pré-configuration
         * depuis le portail partenaire). Miroir de installConfiguration().
         */
        public function install_configuration()
        {
            $pre = $this->read_preload_config();

            // add_option n'écrase pas une valeur déjà présente : on n'efface donc
            // pas une config existante lors d'une réactivation. Les valeurs du
            // preload priment uniquement à la première installation.
            $this->seed_option(self::CONFIG_ENABLED, isset($pre[self::CONFIG_ENABLED]) ? (int) $pre[self::CONFIG_ENABLED] : 1);
            $this->seed_option(self::CONFIG_TRIGGER_MODE, isset($pre[self::CONFIG_TRIGGER_MODE]) ? (string) $pre[self::CONFIG_TRIGGER_MODE] : 'all');
            $this->seed_option(self::CONFIG_CATEGORY_IDS, isset($pre[self::CONFIG_CATEGORY_IDS]) ? (string) $pre[self::CONFIG_CATEGORY_IDS] : '');
            $this->seed_option(self::CONFIG_SHOW_CART, isset($pre[self::CONFIG_SHOW_CART]) ? (int) $pre[self::CONFIG_SHOW_CART] : 1);
            $this->seed_option(self::CONFIG_SHOW_CHECKOUT, isset($pre[self::CONFIG_SHOW_CHECKOUT]) ? (int) $pre[self::CONFIG_SHOW_CHECKOUT] : 1);
            $this->seed_option(self::CONFIG_SHOW_LOGIN, isset($pre[self::CONFIG_SHOW_LOGIN]) ? (int) $pre[self::CONFIG_SHOW_LOGIN] : 1);
            $this->seed_option(self::CONFIG_SHOW_SIGNUP, isset($pre[self::CONFIG_SHOW_SIGNUP]) ? (int) $pre[self::CONFIG_SHOW_SIGNUP] : 1);
            $this->seed_option(self::CONFIG_VALIDITY_DAYS, isset($pre[self::CONFIG_VALIDITY_DAYS]) ? (int) $pre[self::CONFIG_VALIDITY_DAYS] : 365);
            $this->seed_option(self::CONFIG_BUTTON_TEXT, isset($pre[self::CONFIG_BUTTON_TEXT]) ? (string) $pre[self::CONFIG_BUTTON_TEXT] : ''); // vide = texte dans la langue du site
            $this->seed_option(self::CONFIG_APP_URL, isset($pre[self::CONFIG_APP_URL]) ? (string) $pre[self::CONFIG_APP_URL] : self::DEFAULT_APP_URL);
            $this->seed_option(self::CONFIG_SDK_URL, isset($pre[self::CONFIG_SDK_URL]) ? (string) $pre[self::CONFIG_SDK_URL] : self::DEFAULT_SDK_URL);
            $this->seed_option(self::CONFIG_API_URL, isset($pre[self::CONFIG_API_URL]) ? (string) $pre[self::CONFIG_API_URL] : self::DEFAULT_API_URL);

            // Clé API : si fournie par le preload, on l'enregistre puis on lance
            // l'auto-enregistrement du webhook.
            $api_key = isset($pre[self::CONFIG_API_KEY]) ? trim((string) $pre[self::CONFIG_API_KEY]) : '';
            if ($api_key !== '') {
                update_option(self::CONFIG_API_KEY, $api_key);

                // Repli : secret éventuellement pré-rempli dans le ZIP (sans écraser
                // un secret déjà enregistré lors d'une réactivation).
                if ((string) get_option(self::CONFIG_WEBHOOK_SECRET, '') === '' && !empty($pre[self::CONFIG_WEBHOOK_SECRET])) {
                    update_option(self::CONFIG_WEBHOOK_SECRET, (string) $pre[self::CONFIG_WEBHOOK_SECRET]);
                }

                // Auto-enregistrement : déclare l'URL de callback de CE site
                // auprès de SASURF et récupère le secret webhook (s'il est neuf).
                $notice = $this->apply_webhook_registration(
                    $this->register_webhook_with_backend($api_key, $this->get_webhook_url())
                );
                if ($notice['type'] !== 'success') {
                    set_transient('sasurfkyc_admin_notice', $notice, DAY_IN_SECONDS);
                }
            }
        }

        /**
         * Lit le fichier config-preload.json embarqué (clé API + secret + URLs +
         * options). Absent pour un module générique -> tableau vide.
         * Miroir de readPreloadConfig().
         *
         * @return array
         */
        protected function read_preload_config()
        {
            $path = plugin_dir_path($this->plugin_file) . 'config-preload.json';
            if (!is_file($path)) {
                return array();
            }

            $raw  = @file_get_contents($path);
            $data = $raw ? json_decode($raw, true) : null;

            return is_array($data) ? $data : array();
        }

        /**
         * Crée une option seulement si elle n'existe pas encore (ne détruit pas
         * une valeur déjà configurée par le marchand).
         *
         * @param string $name  Nom de l'option.
         * @param mixed  $value Valeur par défaut.
         */
        protected function seed_option($name, $value)
        {
            if (get_option($name, null) === null) {
                add_option($name, $value);
            }
        }

        /**
         * URL configurée (option), sinon valeur par défaut. Les URL étaient
         * auparavant lues dans les constantes : un module pré-configuré pour un
         * autre domaine chargeait quand même le SDK et appelait l'API sur
         * apps/apis.sasurf.com.
         *
         * @param string $option  Nom de l'option.
         * @param string $default Valeur par défaut.
         * @return string URL sans slash final.
         */
        protected function configured_url($option, $default)
        {
            $value = trim((string) get_option($option, ''));
            return rtrim($value !== '' ? $value : $default, '/');
        }

        /** URL de l'application de vérification. */
        public function app_url()
        {
            return $this->configured_url(self::CONFIG_APP_URL, self::DEFAULT_APP_URL);
        }

        /** URL du SDK navigateur. */
        public function sdk_url()
        {
            return $this->configured_url(self::CONFIG_SDK_URL, self::DEFAULT_SDK_URL);
        }

        /** URL de l'API Sasurf (auto-enregistrement du webhook). */
        public function api_url()
        {
            return $this->configured_url(self::CONFIG_API_URL, self::DEFAULT_API_URL);
        }

        // =====================================================================
        // AUTO-ENREGISTREMENT DU WEBHOOK
        // =====================================================================

        /**
         * Déclare l'URL de webhook du site auprès du backend Sasurf (avec la
         * Partner API key). Miroir de registerWebhookWithBackend().
         *
         * Contrat de l'API :
         *  - première déclaration : 2xx {callbackUrl, webhookSecret} ;
         *  - même URL déjà déclarée : 2xx {webhookSecret: null, alreadyRegistered: true}
         *    (le secret existant n'est JAMAIS renvoyé) ;
         *  - autre URL déjà déclarée : 409 WEBHOOK_ALREADY_REGISTERED.
         *
         * @param string $api_key      Partner API key.
         * @param string $callback_url URL publique du endpoint webhook du site.
         * @return array{status:string,secret:string} status = une constante WEBHOOK_*.
         */
        public function register_webhook_with_backend($api_key, $callback_url)
        {
            $endpoint = $this->api_url() . '/api/v1/biometric-verification/register-webhook';

            $response = wp_remote_post(
                $endpoint,
                array(
                    'timeout'   => 15,
                    'sslverify' => true,
                    'headers'   => array(
                        'Content-Type' => 'application/json',
                        'x-api-key'    => $api_key,
                    ),
                    'body'      => wp_json_encode(array('callbackUrl' => $callback_url)),
                )
            );

            if (is_wp_error($response)) {
                $this->log_event('error', 'Webhook auto-register failed', array(
                    'error' => $response->get_error_message(),
                ));
                return array('status' => self::WEBHOOK_FAILED, 'secret' => '');
            }

            $status = (int) wp_remote_retrieve_response_code($response);
            if ($status === 409) {
                return array('status' => self::WEBHOOK_CONFLICT, 'secret' => '');
            }
            if ($status < 200 || $status >= 300) {
                // Le corps n'est pas journalisé : il peut contenir un secret.
                $this->log_event('error', 'Webhook auto-register failed', array('status' => $status));
                return array('status' => self::WEBHOOK_FAILED, 'secret' => '');
            }

            $data   = json_decode(wp_remote_retrieve_body($response), true);
            $secret = (is_array($data) && isset($data['webhookSecret']) && is_string($data['webhookSecret'])) ? trim($data['webhookSecret']) : '';

            if ($secret !== '') {
                return array('status' => self::WEBHOOK_REGISTERED, 'secret' => $secret);
            }
            if (is_array($data) && !empty($data['alreadyRegistered'])) {
                return array('status' => self::WEBHOOK_ALREADY, 'secret' => '');
            }

            $this->log_event('error', 'Webhook auto-register failed: no secret in the response', array('status' => $status));
            return array('status' => self::WEBHOOK_FAILED, 'secret' => '');
        }

        /**
         * Applique le résultat de l'auto-enregistrement : enregistre le secret
         * UNIQUEMENT s'il est fourni (jamais d'écrasement par une valeur vide) et
         * renvoie le message à afficher au marchand.
         *
         * @param array $result Résultat de register_webhook_with_backend().
         * @return array{type:string,message:string}
         */
        public function apply_webhook_registration(array $result)
        {
            if ($result['status'] === self::WEBHOOK_REGISTERED && $result['secret'] !== '') {
                update_option(self::CONFIG_WEBHOOK_SECRET, $result['secret']);
                return array(
                    'type'    => 'success',
                    'message' => $this->admin_text('Webhook enregistré automatiquement auprès de Sasurf : URL et secret configurés.', 'Webhook registered automatically with Sasurf: address and secret are set.'),
                );
            }

            $has_secret = (string) get_option(self::CONFIG_WEBHOOK_SECRET, '') !== '';

            if ($result['status'] === self::WEBHOOK_ALREADY && $has_secret) {
                return array(
                    'type'    => 'success',
                    'message' => $this->admin_text('Webhook déjà enregistré auprès de Sasurf pour cette boutique : le secret en place est conservé.', 'Webhook already registered with Sasurf for this shop: the current secret is kept.'),
                );
            }

            if ($result['status'] === self::WEBHOOK_CONFLICT) {
                // 409 : une AUTRE URL est déclarée pour cette clé API.
                $this->log_event('error', 'Webhook is registered for another URL: reset it from the Sasurf partner dashboard (Webhook settings), then save these settings again');
                return array(
                    'type'    => 'error',
                    'message' => $this->admin_text('Le webhook de cette clé API est déjà enregistré pour une autre adresse. Réinitialisez-le depuis le tableau de bord partenaire Sasurf (réglages Webhook), puis enregistrez de nouveau ces réglages. Tant que ce n’est pas fait, les vérifications ne sont pas confirmées dans cette boutique.', 'The webhook of this API key is already registered for another address. Reset it from the Sasurf partner console (Webhook settings), then save these settings again. Until then, verifications are not confirmed in this shop.'),
                );
            }

            if ($result['status'] === self::WEBHOOK_ALREADY) {
                // Déjà enregistré, mais aucun secret ici : il a été perdu, et
                // l'API ne le renvoie plus jamais.
                $this->log_event('error', 'Webhook secret lost: reset the webhook from the Sasurf partner dashboard (Webhook settings), then save these settings again');
                return array(
                    'type'    => 'error',
                    'message' => $this->admin_text('Le webhook est déjà enregistré auprès de Sasurf, mais son secret est absent de cette boutique. Réinitialisez le webhook depuis le tableau de bord partenaire Sasurf (réglages Webhook), puis enregistrez de nouveau ces réglages. Sans secret, tous les webhooks sont refusés.', 'The webhook is already registered with Sasurf, but its secret is missing from this shop. Reset the webhook from the Sasurf partner console (Webhook settings), then save these settings again. Without a secret, every webhook is refused.'),
                );
            }

            return array(
                'type'    => 'warning',
                'message' => $this->admin_text('Enregistrement automatique du webhook impossible (vérifiez la clé API partenaire et la connexion). Vous pouvez le configurer à la main ci-dessous.', 'The webhook could not be registered automatically (check the partner API key and the connection). You can set it up by hand below.'),
            );
        }

        // =====================================================================
        // ENDPOINTS REST : webhook entrant + statut côté front
        // =====================================================================

        /**
         * Enregistre les routes REST :
         *  - POST /wp-json/sasurfkyc/v1/webhook : webhook entrant signé (Sasurf).
         *  - POST /wp-json/sasurfkyc/v1/status  : actions front (pending/state).
         */
        public function register_rest_routes()
        {
            register_rest_route(
                self::REST_NAMESPACE,
                '/webhook',
                array(
                    'methods'             => 'POST',
                    'callback'            => array($this, 'rest_handle_webhook'),
                    // Accès public : l'authenticité est garantie par la signature HMAC.
                    'permission_callback' => '__return_true',
                )
            );

            register_rest_route(
                self::REST_NAMESPACE,
                '/status',
                array(
                    'methods'             => 'POST',
                    'callback'            => array($this, 'rest_handle_status'),
                    // Intentionally public: the checkout script calls it for guests
                    // as well as logged-in customers. It only reads or records the
                    // verification of the caller's own WooCommerce session, never
                    // writes caller-supplied text to the activity log, and every
                    // parameter is checked against the schema below.
                    'permission_callback' => '__return_true',
                    'args'                => array(
                        'action' => array(
                            'type'     => 'string',
                            'required' => true,
                            'enum'     => array('pending', 'state'),
                        ),
                        'uid'    => array(
                            'type'    => 'string',
                            'pattern' => '^[A-Za-z0-9_-]{1,64}$',
                        ),
                        'key'    => array(
                            'type'      => 'string',
                            'maxLength' => self::VERIFICATION_KEY_MAX_CHARS,
                        ),
                    ),
                )
            );
        }

        /**
         * Webhook entrant : vérifie la signature HMAC-SHA256 (header
         * X-KYC-Signature) sur le corps brut, puis marque la vérification comme
         * confirmée. Miroir de SasurfkycWebhookModuleFrontController.
         *
         * @param WP_REST_Request $request Requête REST.
         * @return WP_REST_Response
         */
        public function rest_handle_webhook(WP_REST_Request $request)
        {
            // Corps brut tel que reçu, indispensable pour recalculer le HMAC.
            $raw_body  = $request->get_body();
            $signature = (string) $request->get_header('x_kyc_signature');

            if (!$this->verify_webhook_signature($raw_body, $signature)) {
                $this->log_event('error', 'Webhook rejected: invalid signature');
                return new WP_REST_Response(array('ok' => false, 'error' => 'invalid_signature'), 401);
            }

            $payload = json_decode($raw_body, true);
            if (!is_array($payload)) {
                $this->log_event('error', 'Webhook rejected: invalid payload');
                return new WP_REST_Response(array('ok' => false, 'error' => 'invalid_payload'), 400);
            }

            // Anti-rejeu : l'horodatage et l'identifiant d'événement font partie
            // du corps SIGNÉ. Un webhook capturé ne peut être rejoué ni plus tard
            // (horodatage périmé) ni deux fois (identifiant déjà traité).
            $stale = $this->webhook_staleness_error($payload);
            if ($stale !== '') {
                $this->log_event('error', 'Webhook rejected: ' . $stale);
                return new WP_REST_Response(array('ok' => false, 'error' => $stale), 400);
            }

            $event_hash = $this->webhook_event_hash($payload);
            if ($event_hash !== '' && !$this->claim_webhook_event($event_hash)) {
                $this->log_event('info', 'Webhook ignored: event already processed');
                return new WP_REST_Response(array('ok' => true, 'duplicate' => true), 200);
            }

            $saved = $this->confirm_webhook_verification($payload);
            if (!$saved && $event_hash !== '') {
                // Rien n'a été appliqué : une nouvelle tentative reste possible.
                $this->release_webhook_event($event_hash);
            }

            $this->log_event(
                $saved ? 'info' : 'error',
                $saved ? 'Webhook verification confirmed' : 'Webhook received but no matching pending verification was found',
                array(
                    'uid'            => isset($payload['verification']['uid']) ? $payload['verification']['uid'] : null,
                    'verified'       => isset($payload['verification']['verified']) ? $payload['verification']['verified'] : null,
                    'externalUserId' => isset($payload['payload']['externalUserId']) ? $payload['payload']['externalUserId'] : null,
                )
            );

            return new WP_REST_Response(array('ok' => (bool) $saved), $saved ? 200 : 200);
        }

        /**
         * Endpoint statut côté front : actions pending / state.
         * Miroir de SasurfkycStatusModuleFrontController.
         *
         * @param WP_REST_Request $request Requête REST.
         * @return WP_REST_Response
         */
        public function rest_handle_status(WP_REST_Request $request)
        {
            // WooCommerce ne charge PAS la session client sur les routes REST
            // tierces : sans elle, get_current_cart_id() retombait sur un jeton
            // visiteur, l'externalUserId ne correspondait plus à celui de la page
            // et le front attendait indéfiniment la confirmation.
            if (function_exists('WC') && function_exists('wc_load_cart') && !WC()->session) {
                wc_load_cart();
            }

            $action = (string) $request->get_param('action');

            if ($action === 'pending') {
                $uid = trim((string) $request->get_param('uid'));
                $key = trim((string) $request->get_param('key'));

                // Route publique : formats bornés. La clé fait ~37 000 caractères en production
                // (mesuré le 2026-11-23) : l'ancienne borne de 1024 refusait chaque
                // enregistrement « pending ». Borne = ce que la colonne TEXT peut contenir.
                if (!preg_match('/^[A-Za-z0-9_-]{1,64}$/', $uid) || $key === '' || strlen($key) > self::VERIFICATION_KEY_MAX_CHARS) {
                    return new WP_REST_Response(array('ok' => false, 'error' => 'invalid_uid_or_key'), 200);
                }

                $saved = $this->upsert_pending_verification($uid, $key);
                $this->log_event(
                    $saved ? 'info' : 'error',
                    $saved ? 'Pending verification saved' : 'Pending verification save failed',
                    array('uid' => $uid)
                );

                return new WP_REST_Response(array('ok' => (bool) $saved), 200);
            }

            if ($action === 'state') {
                $state = $this->get_verification_state();
                return new WP_REST_Response(array(
                    'ok'       => true,
                    'verified' => (bool) $state['verified'],
                    'status'   => $state['status'],
                ), 200);
            }

            // Unreachable with the route schema (enum), kept as a safety net.
            // Nothing is logged: the caller is anonymous.
            return new WP_REST_Response(array('ok' => false, 'error' => 'invalid_action'), 400);
        }

        /**
         * Vérifie la signature HMAC-SHA256 du webhook.
         * Si aucun secret n'est configuré, TOUT webhook est refusé (comportement
         * identique au module PrestaShop). Miroir de verifyWebhookSignature().
         *
         * @param string $raw_body  Corps brut de la requête.
         * @param string $signature Valeur du header X-KYC-Signature.
         * @return bool
         */
        public function verify_webhook_signature($raw_body, $signature)
        {
            $secret = (string) get_option(self::CONFIG_WEBHOOK_SECRET, '');

            // Sans secret, n'importe qui pourrait poster un faux webhook
            // "verified" et débloquer le paiement : on refuse. Le secret est
            // obtenu automatiquement à l'activation (auto-enregistrement).
            if ($secret === '') {
                $this->log_event('error', 'Webhook rejected: no webhook secret configured (re-save the Sasurf settings)');
                return false;
            }

            $computed = hash_hmac('sha256', $raw_body, $secret);

            // hash_equals : comparaison à temps constant contre les timing attacks.
            return hash_equals($computed, (string) $signature);
        }

        // phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.InterpolatedNotPrepared, PluginCheck.Security.DirectDB.UnescapedDBParameter
        // Reason: the plugin's own tables (see install_database()). Table names
        // are built from $wpdb->prefix and constants only, every value goes
        // through $wpdb->prepare() or the $wpdb->insert/update/delete formats,
        // and verification statuses must never be served from a cache.

        /**
         * Confirme une vérification à partir du payload du webhook : retrouve la
         * ligne pending (par uid ou externalUserId), la passe en "verified" et
         * calcule la date d'expiration. Miroir de confirmWebhookVerification().
         *
         * @param array $payload Payload décodé du webhook.
         * @return bool
         */
        public function confirm_webhook_verification(array $payload)
        {
            global $wpdb;

            $verification    = (isset($payload['verification']) && is_array($payload['verification'])) ? $payload['verification'] : array();
            $webhook_payload = (isset($payload['payload']) && is_array($payload['payload'])) ? $payload['payload'] : array();

            // Booléen strict : la chaîne "false" (non vide) ne vaut pas vérification.
            $verified         = isset($verification['verified']) && $verification['verified'] === true;
            $uid              = (isset($verification['uid']) && is_scalar($verification['uid'])) ? (string) $verification['uid'] : '';
            $requested_level  = isset($verification['requestedLevel']) ? (int) $verification['requestedLevel'] : null;
            $achieved_level   = isset($verification['achievedLevel']) ? (int) $verification['achievedLevel'] : null;
            $external_user_id = (isset($webhook_payload['externalUserId']) && is_scalar($webhook_payload['externalUserId'])) ? (string) $webhook_payload['externalUserId'] : '';

            if (!$verified || ($uid === '' && $external_user_id === '')) {
                return false;
            }

            if ($achieved_level === null || $achieved_level < self::MIN_AGE_LEVEL) {
                $this->log_event('error', 'Webhook rejected: verification level is below the age check', array('achievedLevel' => $achieved_level));
                return false;
            }

            // L'externalUserId est choisi par le navigateur qui lance la
            // vérification : on n'accepte que ceux que CETTE boutique a émis
            // (signés par elle). Sans cela, un adulte pouvait faire vérifier
            // l'identifiant d'un autre client ou d'un autre panier.
            if ($external_user_id !== '' && !$this->is_issued_external_user_id($external_user_id)) {
                $this->log_event('error', 'Webhook rejected: externalUserId was not issued by this shop');
                return false;
            }

            $table = $this->verification_table();
            $row   = null;

            if ($uid !== '') {
                $row = $wpdb->get_row(
                    $wpdb->prepare("SELECT * FROM {$table} WHERE verification_uid = %s", $uid),
                    ARRAY_A
                );
            }

            // Ligne "pending" déclarée par un AUTRE acheteur avec cet uid : la
            // vérification appartient à l'identifiant signé, pas à cette ligne.
            if ($row && $external_user_id !== '' && (string) $row['external_user_id'] !== $external_user_id) {
                $row = null;
            }

            if (!$row && $external_user_id !== '') {
                $row = $wpdb->get_row(
                    $wpdb->prepare("SELECT * FROM {$table} WHERE external_user_id = %s ORDER BY updated_at DESC", $external_user_id),
                    ARRAY_A
                );
            }

            $days        = max(1, (int) get_option(self::CONFIG_VALIDITY_DAYS, 365));
            $now         = current_time('mysql');
            $valid_until = gmdate('Y-m-d H:i:s', strtotime('+' . $days . ' days', current_time('timestamp')));

            $verified_data = array(
                'status'          => self::STATUS_VERIFIED,
                'requested_level' => $requested_level,
                'achieved_level'  => $achieved_level,
                'verified_at'     => $now,
                'valid_until'     => $valid_until,
                'payload_json'    => wp_json_encode($payload),
                'updated_at'      => $now,
            );

            if (!$row) {
                // Le webhook part dès la fin de la vérification, souvent AVANT que
                // le navigateur ait signalé la ligne "pending" : sans ce cas, la
                // confirmation était perdue et le client restait bloqué. On ne
                // crée la ligne vérifiée QUE pour un externalUserId émis par cette
                // boutique (signature contrôlée plus haut) ; le client et le
                // panier en sont alors déduits sans risque.
                if ($external_user_id === '') {
                    return false;
                }
                $context = $this->parse_external_user_id($external_user_id);

                $inserted = $wpdb->insert(
                    $table,
                    array_merge(
                        array(
                            'id_blog'          => (int) get_current_blog_id(),
                            'id_cart'          => $context['id_cart'],
                            'id_customer'      => $context['id_customer'],
                            'external_user_id' => $external_user_id,
                            'verification_uid' => $uid !== '' ? $uid : null,
                            'created_at'       => $now,
                        ),
                        $verified_data
                    )
                );

                return $inserted !== false;
            }

            $updated = $wpdb->update(
                $table,
                $verified_data,
                array('id_sasurf_kyc_verification' => (int) $row['id_sasurf_kyc_verification']),
                array('%s', '%d', '%d', '%s', '%s', '%s', '%s'),
                array('%d')
            );

            return $updated !== false;
        }

        // =====================================================================
        // PERSISTANCE DES VÉRIFICATIONS
        // =====================================================================

        /**
         * Insère ou met à jour une vérification "pending" pour le panier/client
         * courant. Miroir de upsertPendingVerification().
         *
         * @param string $uid Identifiant unique de la vérification (SDK).
         * @param string $key Clé associée (SDK).
         * @return bool
         */
        public function upsert_pending_verification($uid, $key)
        {
            global $wpdb;

            $cart_id          = $this->get_current_cart_id();
            $customer_id      = (int) get_current_user_id();
            $external_user_id = $this->build_external_user_id($cart_id, $customer_id);
            $table            = $this->verification_table();
            $now              = current_time('mysql');

            $existing = $wpdb->get_row(
                $wpdb->prepare("SELECT id_sasurf_kyc_verification, status, external_user_id FROM {$table} WHERE verification_uid = %s", $uid),
                ARRAY_A
            );

            $data = array(
                'id_blog'          => (int) get_current_blog_id(),
                'id_cart'          => $cart_id,
                'id_customer'      => $customer_id,
                'external_user_id' => $external_user_id,
                'verification_uid' => $uid,
                'verification_key' => $key,
                'status'           => self::STATUS_PENDING,
                'updated_at'       => $now,
            );

            if ($existing) {
                // Une vérification appartient à l'acheteur qui l'a lancée : un autre
                // acheteur qui en connaîtrait l'uid ne peut pas se l'attacher.
                if ((string) $existing['external_user_id'] !== $external_user_id) {
                    return false;
                }

                // Le webhook est déjà passé : on complète la ligne (panier, client,
                // clé) sans la rétrograder en "pending".
                if ($existing['status'] === self::STATUS_VERIFIED) {
                    unset($data['status']);
                }

                $result = $wpdb->update(
                    $table,
                    $data,
                    array('id_sasurf_kyc_verification' => (int) $existing['id_sasurf_kyc_verification'])
                );

                return $result !== false;
            }

            $data['created_at'] = $now;
            $result = $wpdb->insert($table, $data);

            return $result !== false;
        }

        /**
         * Retourne l'état de vérification du contexte courant (client / panier /
         * externalUserId), en tenant compte de la date d'expiration.
         * Miroir de getVerificationState().
         *
         * @return array{verified:bool,status:string,row?:array|null}
         */
        public function get_verification_state()
        {
            global $wpdb;

            $customer_id      = (int) get_current_user_id();
            $cart_id          = $this->get_current_cart_id();
            $now              = current_time('mysql');
            $external_user_id = $this->build_external_user_id($cart_id, $customer_id);
            $table            = $this->verification_table();

            $cart_key = ($cart_id === null) ? '' : (string) $cart_id;

            if ($customer_id <= 0 && $cart_key === '' && $external_user_id === '') {
                return array('verified' => false, 'status' => 'missing_context');
            }

            // Requête fixe (exigence WordPress.org : pas de SQL assemblé) : chaque
            // branche est neutralisée par son garde quand la valeur manque
            // (client non connecté, panier inconnu, référence vide).
            $row = $wpdb->get_row(
                $wpdb->prepare(
                    "SELECT * FROM {$table} WHERE
                        (%d > 0 AND id_customer = %d AND valid_until IS NOT NULL AND valid_until >= %s)
                        OR (%s <> '' AND id_cart = %s AND status = %s AND valid_until IS NOT NULL AND valid_until >= %s)
                        OR (%s <> '' AND external_user_id = %s AND status = %s AND valid_until IS NOT NULL AND valid_until >= %s)
                    ORDER BY updated_at DESC",
                    $customer_id,
                    $customer_id,
                    $now,
                    $cart_key,
                    $cart_key,
                    self::STATUS_VERIFIED,
                    $now,
                    $external_user_id,
                    $external_user_id,
                    self::STATUS_VERIFIED,
                    $now
                ),
                ARRAY_A
            );

            if ($row) {
                return array('verified' => true, 'status' => self::STATUS_VERIFIED, 'row' => $row);
            }

            // Recherche d'une éventuelle ligne "pending" pour informer le front.
            $pending = $wpdb->get_row(
                $wpdb->prepare(
                    "SELECT * FROM {$table} WHERE id_cart = %s OR external_user_id = %s ORDER BY updated_at DESC",
                    (string) $cart_id,
                    $external_user_id
                ),
                ARRAY_A
            );

            return array(
                'verified' => false,
                'status'   => $pending ? $pending['status'] : 'not_started',
                'row'      => $pending ? $pending : null,
            );
        }

        /**
         * Construit l'externalUserId à partir du panier et du client courant.
         * Miroir de buildExternalUserId() (préfixe "woocommerce" au lieu de
         * "prestashop" pour distinguer la source côté backend).
         *
         * @param string|null $cart_id     Identifiant du panier.
         * @param int         $customer_id Identifiant du client (0 si invité).
         * @return string
         */
        public function build_external_user_id($cart_id, $customer_id)
        {
            $blog_id = (int) get_current_blog_id();

            if ($customer_id > 0) {
                $customer_part = 'customer-' . $customer_id;
            } elseif ($cart_id !== null && $cart_id !== '') {
                $customer_part = 'guest';
            } else {
                $customer_part = 'visitor-' . $this->get_visitor_token();
            }

            return $this->sign_external_user_id(
                sprintf('woocommerce-%d-%s-cart-%s', $blog_id, $customer_part, (string) $cart_id)
            );
        }

        /**
         * Secret propre à la boutique, créé à la première utilisation. Il signe
         * les externalUserId émis (indépendant du secret webhook, qui peut être
         * réinitialisé depuis le tableau de bord partenaire).
         *
         * @return string Chaîne vide si le secret n'a pas pu être créé.
         */
        protected function id_secret()
        {
            $id_secret = (string) get_option(self::CONFIG_ID_SECRET, '');
            if ($id_secret === '') {
                // add_option n'écrase pas : si deux requêtes concourent, la
                // première l'emporte et les deux relisent la même valeur.
                add_option(self::CONFIG_ID_SECRET, bin2hex(random_bytes(32)), '', 'no');
                $id_secret = (string) get_option(self::CONFIG_ID_SECRET, '');
            }

            return $id_secret;
        }

        /**
         * Ajoute à l'identifiant sa signature : <identifiant>_<hmac tronqué>. Séparateur
         * « _ » et non « . » : l'identifiant voyage dans le chemin d'une URL.
         *
         * @param string $base Identifiant construit par build_external_user_id().
         * @return string
         */
        protected function sign_external_user_id($base)
        {
            $id_secret = $this->id_secret();
            if ($id_secret === '') {
                // Pas de secret : identifiant non signé, que le webhook refusera.
                return (string) $base;
            }

            return $base . '_' . substr(hash_hmac('sha256', (string) $base, $id_secret), 0, 32);
        }

        /**
         * L'identifiant a-t-il été émis (signé) par cette boutique ?
         *
         * @param string $external_user_id Identifiant reçu dans le webhook.
         * @return bool
         */
        public function is_issued_external_user_id($external_user_id)
        {
            $external_user_id = (string) $external_user_id;
            $pos              = strrpos($external_user_id, '_');
            if ($pos === false || $this->id_secret() === '') {
                return false;
            }

            return hash_equals($this->sign_external_user_id(substr($external_user_id, 0, $pos)), $external_user_id);
        }

        /**
         * Client et panier portés par un externalUserId. À n'appeler QU'APRÈS
         * is_issued_external_user_id() : la chaîne vient du réseau.
         *
         * @param string $external_user_id Identifiant signé.
         * @return array{id_customer:int,id_cart:string|null}
         */
        protected function parse_external_user_id($external_user_id)
        {
            $context = array('id_customer' => 0, 'id_cart' => null);
            $pos     = strrpos((string) $external_user_id, '_');
            $base    = $pos === false ? (string) $external_user_id : substr((string) $external_user_id, 0, $pos);

            if (preg_match('/^woocommerce-\d+-(?:customer-(\d+)|guest)-cart-(.+)$/', $base, $m)) {
                $context['id_customer'] = $m[1] !== '' ? (int) $m[1] : 0;
                $context['id_cart']     = $m[2];
            }

            return $context;
        }

        /**
         * Erreur d'horodatage d'un webhook, ou '' s'il est récent. L'horodatage
         * (ISO 8601, champ "timestamp") est dans le corps signé ; l'API l'a
         * toujours envoyé, son absence est donc un refus.
         *
         * @param array $payload Payload décodé.
         * @return string '' | 'missing_timestamp' | 'stale_event'
         */
        public function webhook_staleness_error(array $payload)
        {
            $raw       = (isset($payload['timestamp']) && is_string($payload['timestamp'])) ? $payload['timestamp'] : '';
            $timestamp = $raw !== '' ? strtotime($raw) : false;

            if ($timestamp === false) {
                return 'missing_timestamp';
            }

            return abs(time() - $timestamp) > self::WEBHOOK_TOLERANCE_SECONDS ? 'stale_event' : '';
        }

        /**
         * Empreinte de l'identifiant d'événement signé (champ "id"), ou ''.
         *
         * @param array $payload Payload décodé.
         * @return string
         */
        public function webhook_event_hash(array $payload)
        {
            $id = (isset($payload['id']) && is_scalar($payload['id'])) ? (string) $payload['id'] : '';

            return $id !== '' ? hash('sha256', $id) : '';
        }

        /**
         * Réserve un événement. Faux s'il a déjà été traité (rejeu).
         *
         * @param string $event_hash Empreinte de l'identifiant d'événement.
         * @return bool
         */
        protected function claim_webhook_event($event_hash)
        {
            global $wpdb;

            $table = $this->event_table();

            // Purge occasionnelle : au-delà de la tolérance d'horodatage, un
            // identifiant n'a plus à être retenu.
            if (wp_rand(1, 20) === 1) {
                $wpdb->query($wpdb->prepare(
                    "DELETE FROM {$table} WHERE created_at < %s",
                    gmdate('Y-m-d H:i:s', time() - self::EVENT_RETENTION_DAYS * DAY_IN_SECONDS)
                ));
            }

            $inserted = $wpdb->query($wpdb->prepare(
                "INSERT IGNORE INTO {$table} (event_hash, created_at) VALUES (%s, %s)",
                $event_hash,
                gmdate('Y-m-d H:i:s')
            ));

            // 0 ligne insérée = identifiant déjà présent. (Erreur SQL : on traite
            // l'événement, l'horodatage borne déjà le rejeu.)
            return $inserted !== 0;
        }

        /**
         * Libère un événement réservé qui n'a rien modifié.
         *
         * @param string $event_hash Empreinte de l'identifiant d'événement.
         */
        protected function release_webhook_event($event_hash)
        {
            global $wpdb;

            $wpdb->delete($this->event_table(), array('event_hash' => $event_hash), array('%s'));
        }

        // phpcs:enable

        /**
         * Identifiant de panier courant. WooCommerce n'a pas d'ID de panier
         * persistant : on utilise la clé de session WooCommerce (stable pour la
         * durée de la session du visiteur).
         *
         * @return string|null
         */
        protected function get_current_cart_id()
        {
            if (function_exists('WC') && WC()->session) {
                $key = WC()->session->get_customer_id();
                if ($key) {
                    return (string) $key;
                }
            }

            // Repli : jeton visiteur si la session n'est pas initialisée.
            return $this->get_visitor_token();
        }

        /**
         * Jeton de visiteur stocké en cookie (pour les invités).
         * Miroir de getVisitorToken().
         *
         * @return string
         */
        protected function get_visitor_token()
        {
            if (isset($_COOKIE[self::VISITOR_COOKIE]) && $_COOKIE[self::VISITOR_COOKIE] !== '') {
                return sanitize_text_field(wp_unslash($_COOKIE[self::VISITOR_COOKIE]));
            }

            $token = wp_generate_password(24, false, false);

            // Pose le cookie pour ~1 an (en-tête uniquement, non httpOnly car
            // potentiellement relu par le front pour cohérence d'externalUserId).
            if (!headers_sent()) {
                setcookie(
                    self::VISITOR_COOKIE,
                    $token,
                    time() + YEAR_IN_SECONDS,
                    defined('COOKIEPATH') ? COOKIEPATH : '/',
                    defined('COOKIE_DOMAIN') ? COOKIE_DOMAIN : '',
                    is_ssl(),
                    false
                );
            }
            // Disponible immédiatement dans la même requête.
            $_COOKIE[self::VISITOR_COOKIE] = $token;

            return $token;
        }

        // =====================================================================
        // CHARGEMENT DU SDK ET DE LA CONFIG FRONT
        // =====================================================================

        /**
         * Enregistre et localise le script front (checkout.js) avec la config
         * Sasurf. Miroir de hookHeader() + registerFrontendScript().
         */
        public function enqueue_frontend_assets()
        {
            // Mode « catégories » sans produit concerné dans le panier : ni bloc, ni
            // script. Le script construit lui-même le bloc ; chargé partout, il
            // affichait « vérification requise » pour des paniers qui n'y sont
            // pas soumis.
            if (!$this->is_configured() || !$this->should_enforce_verification()) {
                return;
            }

            // Si toutes les visibilités sont désactivées, rien à charger.
            if (
                !$this->bool_option(self::CONFIG_SHOW_CART)
                && !$this->bool_option(self::CONFIG_SHOW_CHECKOUT)
                && !$this->bool_option(self::CONFIG_SHOW_LOGIN)
                && !$this->bool_option(self::CONFIG_SHOW_SIGNUP)
            ) {
                return;
            }

            // On ne charge que sur les pages potentiellement concernées.
            if (!$this->is_relevant_frontend_page()) {
                return;
            }

            $handle  = 'sasurfkyc-checkout';
            $src     = plugins_url('assets/js/checkout.js', $this->plugin_file);
            // Doit suivre la version du plugin : sinon les navigateurs gardent
            // l'ancien checkout.js en cache après une mise à jour.
            $version = self::VERSION;

            wp_register_script($handle, $src, array(), $version, true);

            // Équivalent de Media::addJsDef() : expose la config au script.
            wp_localize_script($handle, 'sasurfKycFrontendConfig', $this->get_frontend_config());

            wp_enqueue_script($handle);
        }

        /**
         * Indique si la page courante est susceptible d'accueillir l'age-gate
         * (panier, commande, compte/login). Évite de charger le SDK partout.
         *
         * @return bool
         */
        protected function is_relevant_frontend_page()
        {
            if (function_exists('is_cart') && is_cart()) {
                return true;
            }
            if (function_exists('is_checkout') && is_checkout()) {
                return true;
            }
            if (function_exists('is_account_page') && is_account_page()) {
                return true;
            }

            return false;
        }

        /**
         * Type de la page courante selon WooCommerce : "cart", "checkout",
         * "account" ou "" (autre page).
         *
         * @return string
         */
        protected function frontend_page_type()
        {
            // is_checkout() d'abord : sur certaines boutiques le panier et la
            // commande partagent une page, et c'est la commande qui prime.
            if (function_exists('is_checkout') && is_checkout()) {
                return 'checkout';
            }
            if (function_exists('is_cart') && is_cart()) {
                return 'cart';
            }
            if (function_exists('is_account_page') && is_account_page()) {
                return 'account';
            }

            return '';
        }

        /**
         * Prépare la configuration exposée au front (clés, URLs, état courant).
         * Miroir de getFrontendConfig().
         *
         * @return array
         */
        /**
         * Textes vus par l'acheteur, dans la langue du site (français si la locale
         * commence par "fr", anglais sinon). Source unique : le rendu serveur les
         * utilise directement et checkout.js les reçoit via sasurfKycStrings.
         *
         * @return array<string,string>
         */
        public function storefront_strings()
        {
            $locale = function_exists('determine_locale') ? determine_locale() : get_locale();

            if (strpos((string) $locale, 'fr') === 0) {
                return array(
                    'requiredTitle'  => 'Vérification de l’âge requise.',
                    'requiredText'   => 'Vérifiez votre âge pour débloquer le paiement.',
                    'hint'           => 'Cliquez sur le bouton ci-dessus pour confirmer que vous avez 18 ans ou plus.',
                    'pending'        => 'Vérification en cours, en attente de confirmation…',
                    'received'       => 'Vérification reçue, confirmation en cours…',
                    'complete'       => 'Âge vérifié. Rechargement de la page…',
                    'persistError'   => 'Impossible d’enregistrer la vérification pour le moment. Réessayez.',
                    'sdkError'       => 'Le service de vérification est indisponible. Réessayez dans un instant.',
                    'verifiedTitle'  => 'Âge vérifié.',
                    'verifiedText'   => 'Vous pouvez passer au paiement.',
                    'orderBlocked'   => 'Vérifiez votre âge avant de payer.',
                    'button'         => 'Vérifier mon âge',
                    'buttonVerified' => 'Vérifié',
                    'buttonLoading'  => 'Ouverture…',
                );
            }

            return array(
                'requiredTitle'  => 'Age verification required.',
                'requiredText'   => 'Verify your age to unlock payment.',
                'hint'           => 'Click the button above to confirm you are 18 or older.',
                'pending'        => 'Verification in progress, waiting for confirmation…',
                'received'       => 'Verification received, confirming…',
                'complete'       => 'Age verified. Reloading…',
                'persistError'   => 'Could not save the verification yet. Please try again.',
                'sdkError'       => 'The verification service is unavailable. Please try again shortly.',
                'verifiedTitle'  => 'Age verified.',
                'verifiedText'   => 'You can continue to payment.',
                'orderBlocked'   => 'Please verify your age before paying.',
                'button'         => 'Verify my age',
                'buttonVerified' => 'Verified',
                'buttonLoading'  => 'Opening…',
            );
        }

        public function get_frontend_config()
        {
            $strings          = $this->storefront_strings();
            $state            = $this->get_verification_state();
            $customer_id      = (int) get_current_user_id();
            $cart_id          = $this->get_current_cart_id();
            $external_user_id = $this->build_external_user_id($cart_id, $customer_id);

            return array(
                'sasurfKycVerified'      => (bool) $state['verified'],
                'sasurfKycStatus'        => $state['status'],
                'sasurfKycApiKey'        => (string) get_option(self::CONFIG_API_KEY, ''),
                'sasurfKycAppUrl'        => $this->app_url(),
                'sasurfKycSdkUrl'        => $this->sdk_url(),
                'sasurfKycStatusUrl'     => $this->get_status_url(),
                // Type de page vu par WooCommerce. Le script ne peut pas le deviner
                // seul : l'adresse est traduite (/panier/, /commander/) et le panier
                // en blocs n'a aucune des classes du panier classique.
                'sasurfKycPageType'      => $this->frontend_page_type(),
                // Jeton REST, pour les clients connectés uniquement : c'est lui qui
                // fait reconnaître leur session par l'API REST de WordPress. Les
                // visiteurs n'en ont pas besoin (et leurs pages peuvent être mises
                // en cache, ce qui périmerait le jeton).
                'sasurfKycRestNonce'     => is_user_logged_in() ? wp_create_nonce('wp_rest') : '',
                'sasurfKycWebhookUrl'    => $this->get_webhook_url(),
                'sasurfKycExternalUserId'=> $external_user_id,
                'sasurfKycButtonText'    => get_option(self::CONFIG_BUTTON_TEXT) ? (string) get_option(self::CONFIG_BUTTON_TEXT) : $strings['button'],
                'sasurfKycStrings'       => $strings,
                'sasurfKycPlacement'     => (function_exists('is_cart') && is_cart()) ? 'cart' : 'checkout',
                'sasurfKycShowCart'      => $this->bool_option(self::CONFIG_SHOW_CART),
                'sasurfKycShowCheckout'  => $this->bool_option(self::CONFIG_SHOW_CHECKOUT),
                'sasurfKycShowLogin'     => $this->bool_option(self::CONFIG_SHOW_LOGIN),
                'sasurfKycShowSignup'    => $this->bool_option(self::CONFIG_SHOW_SIGNUP),
            );
        }

        // =====================================================================
        // AFFICHAGE DU BLOC AGE-GATE (rendu serveur)
        // =====================================================================

        /** Rendu sur le panier. */
        public function maybe_render_cart_block()
        {
            if (!$this->is_configured() || !$this->bool_option(self::CONFIG_SHOW_CART) || !$this->should_enforce_verification()) {
                return;
            }
            echo $this->render_verification_block(); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
        }

        /** Rendu sur le checkout, avant la section paiement. */
        public function maybe_render_checkout_block()
        {
            if (!$this->is_configured() || !$this->bool_option(self::CONFIG_SHOW_CHECKOUT) || !$this->should_enforce_verification()) {
                return;
            }
            echo $this->render_verification_block(); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
        }

        /** Rendu après le formulaire de connexion. */
        public function maybe_render_login_block()
        {
            if (!$this->is_configured() || !$this->bool_option(self::CONFIG_SHOW_LOGIN) || !$this->should_enforce_verification()) {
                return;
            }
            echo $this->render_verification_block(); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
        }

        /** Rendu après le formulaire d'inscription. */
        public function maybe_render_signup_block()
        {
            if (!$this->is_configured() || !$this->bool_option(self::CONFIG_SHOW_SIGNUP) || !$this->should_enforce_verification()) {
                return;
            }
            echo $this->render_verification_block(); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
        }

        /**
         * Construit le HTML du bloc de vérification (équivalent du template
         * Smarty payment_top.tpl). Toutes les valeurs dynamiques sont échappées.
         *
         * @return string
         */
        protected function render_verification_block()
        {
            $cfg = $this->get_frontend_config();

            $verified = !empty($cfg['sasurfKycVerified']);
            $status   = (string) $cfg['sasurfKycStatus'];

            ob_start();
            ?>
            <div
                id="sasurf-kyc-age-gate"
                class="sasurf-kyc-age-gate"
                data-sdk-url="<?php echo esc_attr($cfg['sasurfKycSdkUrl']); ?>"
                data-app-url="<?php echo esc_attr($cfg['sasurfKycAppUrl']); ?>"
                data-api-key="<?php echo esc_attr($cfg['sasurfKycApiKey']); ?>"
                data-external-user-id="<?php echo esc_attr($cfg['sasurfKycExternalUserId']); ?>"
                data-status-url="<?php echo esc_attr($cfg['sasurfKycStatusUrl']); ?>"
                data-button-text="<?php echo esc_attr($cfg['sasurfKycButtonText']); ?>"
                data-verified="<?php echo $verified ? '1' : '0'; ?>"
                data-status="<?php echo esc_attr($status); ?>"
            >
                <div class="woocommerce-info sasurf-kyc-notice <?php echo $verified ? 'sasurf-kyc-notice--success' : 'sasurf-kyc-notice--warning'; ?>">
                    <?php $s = $cfg['sasurfKycStrings']; ?>
                    <?php if ($verified) : ?>
                        <strong><?php echo esc_html($s['verifiedTitle']); ?></strong>
                        <?php echo esc_html($s['verifiedText']); ?>
                    <?php else : ?>
                        <strong><?php echo esc_html($s['requiredTitle']); ?></strong>
                        <?php echo esc_html($s['requiredText']); ?>
                    <?php endif; ?>
                </div>

                <?php if (!$verified) : ?>
                    <div id="sasurf-kyc-button-container"></div>
                    <div id="sasurf-kyc-status" class="small text-muted" style="margin-top:8px;">
                        <?php echo esc_html($status === self::STATUS_PENDING ? $s['pending'] : $s['hint']); ?>
                    </div>
                <?php endif; ?>
            </div>
            <?php
            return (string) ob_get_clean();
        }

        // =====================================================================
        // BLOCAGE DE LA COMMANDE
        // =====================================================================

        /**
         * Bloque la validation de commande tant que la vérification d'âge n'est
         * pas confirmée. Équivalent de actionValidateOrderBefore (PrestaShop).
         * Déclenché par le hook woocommerce_checkout_process.
         */
        public function enforce_verification_on_checkout()
        {
            if (!$this->is_configured() || !$this->should_enforce_verification()) {
                return;
            }

            $state = $this->get_verification_state();
            if (empty($state['verified'])) {
                // wc_add_notice + exception = la commande est refusée et l'erreur
                // s'affiche au client (mécanisme standard WooCommerce).
                $strings = $this->storefront_strings();
                wc_add_notice(esc_html($strings['orderBlocked']), 'error');
            }
        }

        /**
         * Même blocage pour le paiement en blocs (Store API), qui ne déclenche
         * pas woocommerce_checkout_process. L'exception de route est renvoyée
         * au navigateur, qui affiche le message à l'acheteur.
         *
         * @param WC_Order|null        $order   Commande en cours de création.
         * @param WP_REST_Request|null $request Requête Store API.
         * @throws Exception Quand la vérification d'âge manque.
         */
        public function enforce_verification_on_store_api($order = null, $request = null)
        {
            if (!$this->is_configured() || !$this->should_enforce_verification()) {
                return;
            }

            $state = $this->get_verification_state();
            if (!empty($state['verified'])) {
                return;
            }

            $this->log_event('warning', 'Order blocked (Store API): age verification required');
            $strings = $this->storefront_strings();

            if (class_exists('Automattic\WooCommerce\StoreApi\Exceptions\RouteException')) {
                throw new \Automattic\WooCommerce\StoreApi\Exceptions\RouteException(
                    'sasurfkyc_age_verification_required',
                    esc_html($strings['orderBlocked']),
                    403
                );
            }

            throw new Exception(esc_html($strings['orderBlocked']));
        }

        /**
         * Paiement en blocs : refuse « Commander » avant que WooCommerce ne
         * contrôle le moyen de paiement, pour que l'acheteur lise le motif réel
         * (âge à vérifier) et non « Aucun moyen de paiement fourni ».
         *
         * @param mixed           $response Réponse déjà décidée, ou null.
         * @param array           $handler  Gestionnaire de la route (inutilisé).
         * @param WP_REST_Request $request  Requête REST en cours.
         * @return mixed La réponse reçue, ou un WP_Error 403 si l'âge manque.
         */
        public function refuse_unverified_store_checkout($response, $handler, $request)
        {
            if (is_wp_error($response) || !($request instanceof WP_REST_Request)) {
                return $response;
            }

            $is_checkout = $request->get_method() === 'POST'
                && preg_match('#^/wc/store(/v\d+)?/checkout$#', (string) $request->get_route());
            if (!$is_checkout || !$this->is_configured()) {
                return $response;
            }

            // À ce stade la route n'a pas encore chargé la session ni le panier :
            // sans eux, un invité déjà vérifié ne serait pas reconnu.
            if (function_exists('WC') && function_exists('wc_load_cart') && (!WC()->session || !WC()->cart)) {
                wc_load_cart();
            }

            if (!$this->should_enforce_verification()) {
                return $response;
            }

            $state = $this->get_verification_state();
            if (!empty($state['verified'])) {
                return $response;
            }

            $this->log_event('warning', 'Order blocked (Store API, before payment check): age verification required');
            $strings = $this->storefront_strings();

            return new WP_Error('sasurfkyc_age_verification_required', $strings['orderBlocked'], array('status' => 403));
        }

        /**
         * Masque tous les moyens de paiement tant que la vérification n'est pas
         * confirmée. Équivalent de actionPresentPaymentOptions.
         *
         * Contrôle SERVEUR : il ne dépend plus de l'option d'affichage « Show on
         * checkout » (la désactiver levait aussi le blocage). Seule exception, la
         * page « order-pay » (lien de paiement créé par le marchand), où le
         * comportement d'avant est conservé tel quel.
         *
         * @param array $gateways Passerelles de paiement disponibles.
         * @return array
         */
        public function maybe_hide_payment_gateways($gateways)
        {
            // On n'agit qu'en contexte boutique (jamais en admin).
            if (is_admin() || !$this->is_configured()) {
                return $gateways;
            }

            if (
                function_exists('is_checkout_pay_page') && is_checkout_pay_page()
                && !$this->bool_option(self::CONFIG_SHOW_CHECKOUT)
            ) {
                return $gateways;
            }

            if (!$this->should_enforce_verification()) {
                return $gateways;
            }

            $state = $this->get_verification_state();
            if (empty($state['verified'])) {
                return array();
            }

            return $gateways;
        }

        /**
         * Paiement classique : remplace « aucun moyen de paiement disponible »
         * par la raison réelle quand c'est ce module qui les masque.
         *
         * @param string $message Message par défaut de WooCommerce.
         * @return string
         */
        public function no_payment_methods_message($message)
        {
            if (is_admin() || !$this->is_configured() || !$this->should_enforce_verification()) {
                return $message;
            }

            $state = $this->get_verification_state();
            if (!empty($state['verified'])) {
                return $message;
            }

            $strings = $this->storefront_strings();

            return esc_html($strings['orderBlocked']);
        }

        // =====================================================================
        // RÈGLES MÉTIER (déclenchement selon catégories)
        // =====================================================================

        /**
         * Détermine s'il faut imposer la vérification : "all" (toujours) ou
         * "categories" (uniquement si une catégorie restreinte est dans le panier).
         * Miroir de shouldEnforceVerification().
         *
         * @return bool
         */
        protected function should_enforce_verification()
        {
            $mode = (string) get_option(self::CONFIG_TRIGGER_MODE, 'all');

            if ($mode !== 'categories') {
                return true;
            }

            $selected = $this->get_configured_category_ids();
            if (!$selected) {
                return false;
            }

            if (!function_exists('WC') || !WC()->cart) {
                return false;
            }

            // Un produit rangé seulement dans une SOUS-catégorie d'une catégorie
            // restreinte est restreint lui aussi.
            $selected = $this->with_descendant_categories($selected);

            foreach (WC()->cart->get_cart() as $cart_item) {
                $product_id = isset($cart_item['product_id']) ? (int) $cart_item['product_id'] : 0;
                if ($product_id <= 0) {
                    continue;
                }

                // Catégories WooCommerce du produit (affectations directes seulement).
                $term_ids = wc_get_product_term_ids($product_id, 'product_cat');
                if (array_intersect($selected, array_map('intval', $term_ids ?: array()))) {
                    return true;
                }
            }

            return false;
        }

        /**
         * Complète une liste de catégories par toutes leurs sous-catégories.
         *
         * @param int[] $category_ids Catégories choisies par le marchand.
         * @return int[]
         */
        protected function with_descendant_categories(array $category_ids)
        {
            $all = $category_ids;

            foreach ($category_ids as $category_id) {
                $children = get_term_children((int) $category_id, 'product_cat');
                if (is_array($children)) {
                    $all = array_merge($all, array_map('intval', $children));
                }
            }

            return array_values(array_unique($all));
        }

        /**
         * Renvoie la liste d'IDs de catégories configurées.
         * Miroir de getConfiguredCategoryIds().
         *
         * @return int[]
         */
        protected function get_configured_category_ids()
        {
            $raw = trim((string) get_option(self::CONFIG_CATEGORY_IDS, ''));
            if ($raw === '') {
                return array();
            }

            return array_values(array_filter(array_map('intval', explode(',', $raw)), function ($id) {
                return $id > 0;
            }));
        }

        // =====================================================================
        // JOURNAL
        // =====================================================================

        // phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.InterpolatedNotPrepared, PluginCheck.Security.DirectDB.UnescapedDBParameter
        // Reason: the plugin's own activity-log table; same rules as above.

        /**
         * Insère une entrée de journal. Miroir de logModuleEvent().
         *
         * @param string $level   Niveau (info/warning/error).
         * @param string $message Message court.
         * @param array  $context Contexte additionnel (sérialisé en JSON).
         * @return bool
         */
        public function log_event($level, $message, array $context = array())
        {
            global $wpdb;

            $table   = $this->log_table();
            $level   = in_array((string) $level, array('info', 'warning', 'error'), true) ? (string) $level : 'info';
            $payload = wp_json_encode($context);
            if ($payload && strlen($payload) > self::LOG_CONTEXT_MAX_CHARS) {
                $payload = wp_json_encode(array('truncated' => mb_substr($payload, 0, self::LOG_CONTEXT_MAX_CHARS)));
            }

            // Purge occasionnelle : le journal reste borné en âge et en taille.
            if (wp_rand(1, 50) === 1) {
                $this->prune_logs();
            }

            $result = $wpdb->insert(
                $table,
                array(
                    'level'        => $level,
                    'message'      => mb_substr((string) $message, 0, 255),
                    'context_json' => $payload ? $payload : '{}',
                    'created_at'   => current_time('mysql'),
                ),
                array('%s', '%s', '%s', '%s')
            );

            return $result !== false;
        }

        /**
         * Supprime les entrées de journal trop anciennes, puis celles au-delà du
         * nombre maximal de lignes.
         */
        protected function prune_logs()
        {
            global $wpdb;

            $table = $this->log_table();

            $wpdb->query($wpdb->prepare(
                "DELETE FROM {$table} WHERE created_at < %s",
                gmdate('Y-m-d H:i:s', current_time('timestamp') - self::LOG_RETENTION_DAYS * DAY_IN_SECONDS)
            ));

            $max_id = (int) $wpdb->get_var("SELECT MAX(id_sasurf_kyc_log) FROM {$table}");
            if ($max_id > self::LOG_MAX_ROWS) {
                $wpdb->query($wpdb->prepare(
                    "DELETE FROM {$table} WHERE id_sasurf_kyc_log <= %d",
                    $max_id - self::LOG_MAX_ROWS
                ));
            }
        }

        /**
         * Récupère les dernières entrées de journal.
         *
         * @param int $limit Nombre maximum de lignes.
         * @return array
         */
        protected function get_recent_logs($limit = 50)
        {
            global $wpdb;

            $table = $this->log_table();
            $rows  = $wpdb->get_results(
                $wpdb->prepare("SELECT * FROM {$table} ORDER BY created_at DESC LIMIT %d", (int) $limit),
                ARRAY_A
            );

            return $rows ? $rows : array();
        }

        // phpcs:enable

        // =====================================================================
        // ADMINISTRATION (page de réglages)
        // =====================================================================

        /**
         * Texte d'administration dans la langue de l'administrateur connecté :
         * français si sa langue commence par « fr », anglais sinon. Le module
         * n'embarque pas de fichiers de traduction, d'où ce choix à deux langues.
         *
         * @param string $french  Texte français.
         * @param string $english Texte anglais.
         * @return string
         */
        protected function admin_text($french, $english)
        {
            $locale = function_exists('get_user_locale') ? get_user_locale() : get_locale();

            return strpos((string) $locale, 'fr') === 0 ? $french : $english;
        }

        /** Ajoute la page de réglages dans le menu WooCommerce. */
        public function register_admin_menu()
        {
            add_submenu_page(
                'woocommerce',
                __('SASURF', 'sasurf'),
                __('SASURF', 'sasurf'),
                'manage_woocommerce',
                'sasurfkyc-settings',
                array($this, 'render_admin_page')
            );
        }

        /** Ajoute le lien "Réglages" sur la ligne du plugin. */
        public function add_settings_link($links)
        {
            $url  = admin_url('admin.php?page=sasurfkyc-settings');
            $link = '<a href="' . esc_url($url) . '">' . esc_html($this->admin_text('Réglages', 'Settings')) . '</a>';
            array_unshift($links, $link);

            return $links;
        }

        /**
         * Traite la soumission du formulaire de réglages (avec nonce), enregistre
         * les options et lance l'auto-enregistrement du webhook.
         * Miroir de la branche getContent() du module PrestaShop.
         */
        public function handle_admin_settings_save()
        {
            if (!isset($_POST['submitSasurfKycSettings'])) {
                return;
            }

            if (!current_user_can('manage_woocommerce')) {
                return;
            }

            // Vérification du nonce CSRF.
            check_admin_referer('sasurfkyc_save_settings', 'sasurfkyc_nonce');

            update_option(self::CONFIG_ENABLED, isset($_POST[self::CONFIG_ENABLED]) ? 1 : 0);
            update_option(self::CONFIG_API_KEY, isset($_POST[self::CONFIG_API_KEY]) ? trim(sanitize_text_field(wp_unslash($_POST[self::CONFIG_API_KEY]))) : '');
            // Secret : un champ vide ne l'efface pas (l'API ne le renvoie plus, il
            // serait perdu). Un secret collé à la main remplace l'ancien.
            $posted_secret = isset($_POST[self::CONFIG_WEBHOOK_SECRET]) ? trim(sanitize_text_field(wp_unslash($_POST[self::CONFIG_WEBHOOK_SECRET]))) : '';
            if ($posted_secret !== '') {
                update_option(self::CONFIG_WEBHOOK_SECRET, $posted_secret);
            }
            $validity_days = isset($_POST[self::CONFIG_VALIDITY_DAYS]) ? (int) sanitize_text_field(wp_unslash($_POST[self::CONFIG_VALIDITY_DAYS])) : 0;
            update_option(self::CONFIG_VALIDITY_DAYS, $validity_days > 0 ? $validity_days : 365);
            update_option(self::CONFIG_BUTTON_TEXT, isset($_POST[self::CONFIG_BUTTON_TEXT]) ? trim(sanitize_text_field(wp_unslash($_POST[self::CONFIG_BUTTON_TEXT]))) : '');
            $trigger_mode = isset($_POST[self::CONFIG_TRIGGER_MODE]) ? sanitize_key(wp_unslash($_POST[self::CONFIG_TRIGGER_MODE])) : '';
            update_option(self::CONFIG_TRIGGER_MODE, in_array($trigger_mode, array('all', 'categories'), true) ? $trigger_mode : 'all');
            update_option(self::CONFIG_SHOW_CART, isset($_POST[self::CONFIG_SHOW_CART]) ? 1 : 0);
            update_option(self::CONFIG_SHOW_CHECKOUT, isset($_POST[self::CONFIG_SHOW_CHECKOUT]) ? 1 : 0);
            update_option(self::CONFIG_SHOW_LOGIN, isset($_POST[self::CONFIG_SHOW_LOGIN]) ? 1 : 0);
            update_option(self::CONFIG_SHOW_SIGNUP, isset($_POST[self::CONFIG_SHOW_SIGNUP]) ? 1 : 0);

            // Catégories restreintes (liste d'entiers séparés par des virgules).
            $category_ids = isset($_POST[self::CONFIG_CATEGORY_IDS]) ? array_map('absint', (array) wp_unslash($_POST[self::CONFIG_CATEGORY_IDS])) : array();
            $category_ids = array_values(array_filter($category_ids, function ($id) {
                return $id > 0;
            }));
            update_option(self::CONFIG_CATEGORY_IDS, implode(',', $category_ids));

            // Auto-enregistrement du webhook (récupère le secret automatiquement).
            $api_key = (string) get_option(self::CONFIG_API_KEY, '');
            if ($api_key !== '') {
                set_transient(
                    'sasurfkyc_admin_notice',
                    $this->apply_webhook_registration(
                        $this->register_webhook_with_backend($api_key, $this->get_webhook_url())
                    ),
                    30
                );
            }

            // Redirection PRG (Post/Redirect/Get) pour éviter le re-POST.
            wp_safe_redirect(add_query_arg(array('page' => 'sasurfkyc-settings', 'updated' => '1'), admin_url('admin.php')));
            exit;
        }

        /** Affiche la page de réglages (formulaire + journal). */
        public function render_admin_page()
        {
            if (!current_user_can('manage_woocommerce')) {
                return;
            }

            $webhook_url = $this->get_webhook_url();
            $logs        = $this->get_recent_logs();
            $notice      = get_transient('sasurfkyc_admin_notice');
            if ($notice) {
                delete_transient('sasurfkyc_admin_notice');
            }

            // Catégories produit WooCommerce (pour la sélection).
            $product_cats = array();
            if (taxonomy_exists('product_cat')) {
                $terms = get_terms(array('taxonomy' => 'product_cat', 'hide_empty' => false));
                if (!is_wp_error($terms)) {
                    $product_cats = $terms;
                }
            }
            $selected_cats = $this->get_configured_category_ids();
            ?>
            <div class="wrap">
                <h1><?php echo esc_html($this->admin_text('SASURF — vérification d’identité et d’âge', 'SASURF — identity and age verification')); ?></h1>

                <?php // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- display-only flag set by our own redirect after a nonce-checked save. ?>
                <?php if (isset($_GET['updated'])) : ?>
                    <div class="notice notice-success is-dismissible"><p><?php echo esc_html($this->admin_text('Réglages enregistrés.', 'Settings updated.')); ?></p></div>
                <?php endif; ?>

                <?php if (is_array($notice) && !empty($notice['message'])) : ?>
                    <div class="notice notice-<?php echo esc_attr(in_array($notice['type'], array('success', 'warning', 'error'), true) ? $notice['type'] : 'warning'); ?> is-dismissible">
                        <p><?php echo esc_html($notice['message']); ?></p>
                    </div>
                <?php endif; ?>

                <form method="post" action="">
                    <?php wp_nonce_field('sasurfkyc_save_settings', 'sasurfkyc_nonce'); ?>

                    <table class="form-table" role="presentation">
                        <tr>
                            <th scope="row"><?php echo esc_html($this->admin_text('Activer le module', 'Enable module')); ?></th>
                            <td>
                                <label>
                                    <input type="checkbox" name="<?php echo esc_attr(self::CONFIG_ENABLED); ?>" value="1" <?php checked($this->bool_option(self::CONFIG_ENABLED)); ?> />
                                    <?php echo esc_html($this->admin_text('Oui', 'Yes')); ?>
                                </label>
                            </td>
                        </tr>
                        <tr>
                            <th scope="row"><label for="sasurf_api_key"><?php echo esc_html($this->admin_text('Clé API partenaire', 'Partner API key')); ?></label></th>
                            <td>
                                <input type="text" id="sasurf_api_key" class="regular-text" name="<?php echo esc_attr(self::CONFIG_API_KEY); ?>" value="<?php echo esc_attr((string) get_option(self::CONFIG_API_KEY, '')); ?>" required />
                                <p class="description">
                                    <?php echo esc_html($this->admin_text('Pas encore de compte ? Créez-le dans la console partenaire SASURF, puis copiez la clé API de votre application :', 'No account yet? Create one in the SASURF partner console, then copy your application\'s API key:')); ?>
                                    <a href="<?php echo esc_url(self::PARTNER_CONSOLE_URL); ?>" target="_blank" rel="noopener"><?php echo esc_html(self::PARTNER_CONSOLE_URL); ?></a>
                                </p>
                            </td>
                        </tr>
                        <tr>
                            <th scope="row"><?php echo esc_html($this->admin_text('Secret du webhook', 'Webhook secret')); ?></th>
                            <td>
                                <?php echo $this->render_webhook_help($webhook_url); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped ?>
                            </td>
                        </tr>
                        <tr>
                            <th scope="row"><label for="sasurf_button_text"><?php echo esc_html($this->admin_text('Texte du bouton', 'Button text')); ?></label></th>
                            <td>
                                <input type="text" id="sasurf_button_text" class="regular-text" name="<?php echo esc_attr(self::CONFIG_BUTTON_TEXT); ?>" value="<?php echo esc_attr((string) get_option(self::CONFIG_BUTTON_TEXT, '')); ?>" placeholder="<?php echo esc_attr($this->storefront_strings()['button']); ?>" />
                            </td>
                        </tr>
                        <tr>
                            <th scope="row"><label for="sasurf_validity_days"><?php echo esc_html($this->admin_text('Durée de validité de la vérification (jours)', 'Verification validity (days)')); ?></label></th>
                            <td>
                                <input type="number" min="1" id="sasurf_validity_days" name="<?php echo esc_attr(self::CONFIG_VALIDITY_DAYS); ?>" value="<?php echo esc_attr((string) get_option(self::CONFIG_VALIDITY_DAYS, 365)); ?>" required />
                                <p class="description"><?php echo esc_html($this->admin_text('Recommandé : 365 à 540 jours.', 'Recommended: 365 to 540 days.')); ?></p>
                            </td>
                        </tr>
                        <tr>
                            <th scope="row"><label for="sasurf_trigger_mode"><?php echo esc_html($this->admin_text('Quand demander la vérification', 'When to ask for the verification')); ?></label></th>
                            <td>
                                <?php $mode = (string) get_option(self::CONFIG_TRIGGER_MODE, 'all'); ?>
                                <select id="sasurf_trigger_mode" name="<?php echo esc_attr(self::CONFIG_TRIGGER_MODE); ?>">
                                    <option value="all" <?php selected($mode, 'all'); ?>><?php echo esc_html($this->admin_text('Tous les paniers', 'All carts')); ?></option>
                                    <option value="categories" <?php selected($mode, 'categories'); ?>><?php echo esc_html($this->admin_text('Seulement si le panier contient une catégorie choisie', 'Only when selected categories are in cart')); ?></option>
                                </select>
                            </td>
                        </tr>
                        <tr>
                            <th scope="row"><?php echo esc_html($this->admin_text('Catégories concernées', 'Restricted categories')); ?></th>
                            <td>
                                <select name="<?php echo esc_attr(self::CONFIG_CATEGORY_IDS); ?>[]" multiple size="6" style="min-width:260px;">
                                    <?php foreach ($product_cats as $cat) : ?>
                                        <option value="<?php echo esc_attr($cat->term_id); ?>" <?php echo in_array((int) $cat->term_id, $selected_cats, true) ? 'selected' : ''; ?>>
                                            <?php echo esc_html($cat->name); ?>
                                        </option>
                                    <?php endforeach; ?>
                                </select>
                                <p class="description"><?php echo esc_html($this->admin_text('Utilisé seulement avec le mode « catégories choisies ». Les sous-catégories d’une catégorie choisie sont incluses.', 'Used only when trigger mode is "selected categories". Sub-categories of a selected category are included.')); ?></p>
                            </td>
                        </tr>
                        <tr>
                            <th scope="row"><?php echo esc_html($this->admin_text('Affichage', 'Display')); ?></th>
                            <td>
                                <label style="display:block;margin-bottom:4px;"><input type="checkbox" name="<?php echo esc_attr(self::CONFIG_SHOW_CART); ?>" value="1" <?php checked($this->bool_option(self::CONFIG_SHOW_CART)); ?> /> <?php echo esc_html($this->admin_text('Afficher sur le panier', 'Show on cart')); ?></label>
                                <label style="display:block;margin-bottom:4px;"><input type="checkbox" name="<?php echo esc_attr(self::CONFIG_SHOW_CHECKOUT); ?>" value="1" <?php checked($this->bool_option(self::CONFIG_SHOW_CHECKOUT)); ?> /> <?php echo esc_html($this->admin_text('Afficher sur la page de paiement', 'Show on checkout')); ?></label>
                                <label style="display:block;margin-bottom:4px;"><input type="checkbox" name="<?php echo esc_attr(self::CONFIG_SHOW_LOGIN); ?>" value="1" <?php checked($this->bool_option(self::CONFIG_SHOW_LOGIN)); ?> /> <?php echo esc_html($this->admin_text('Afficher sur la connexion', 'Show on login')); ?></label>
                                <label style="display:block;margin-bottom:4px;"><input type="checkbox" name="<?php echo esc_attr(self::CONFIG_SHOW_SIGNUP); ?>" value="1" <?php checked($this->bool_option(self::CONFIG_SHOW_SIGNUP)); ?> /> <?php echo esc_html($this->admin_text('Afficher sur l’inscription', 'Show on sign up')); ?></label>
                            </td>
                        </tr>
                    </table>

                    <div class="notice notice-info inline" style="padding:12px;margin:12px 0;">
                        <strong><?php echo esc_html($this->admin_text('Adresse du webhook de cette boutique (enregistrée automatiquement auprès de Sasurf) :', 'Webhook address of this shop (registered automatically with Sasurf):')); ?></strong><br>
                        <code><?php echo esc_html($webhook_url); ?></code><br><br>
                        <?php echo esc_html($this->admin_text('Le niveau de vérification se règle dans la console partenaire Sasurf, sur l’application liée à cette clé API.', 'The verification level is set in the Sasurf partner console, on the application linked to this API key.')); ?>
                    </div>

                    <?php submit_button($this->admin_text('Enregistrer', 'Save'), 'primary', 'submitSasurfKycSettings'); ?>
                </form>

                <?php echo $this->render_logs_html($logs); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped ?>
            </div>
            <?php
        }

        /**
         * Bloc d'aide "Webhook secret — 3 étapes" + champ secret.
         * Miroir de renderWebhookHelp().
         *
         * @param string $callback_url URL du webhook.
         * @return string
         */
        protected function render_webhook_help($callback_url)
        {
            $secret = (string) get_option(self::CONFIG_WEBHOOK_SECRET, '');

            ob_start();
            ?>
            <div style="border:1px solid #e0e0e0;border-radius:10px;padding:16px;margin-bottom:12px;background:#fafafa">
                <h3 style="margin-top:0"><?php echo esc_html($this->admin_text('Webhook secret — 3 étapes', 'Webhook secret — 3 steps')); ?></h3>
                <ol style="padding-left:20px;line-height:1.7">
                    <li><?php echo esc_html($this->admin_text('Copiez l\'URL du webhook ci-dessous.', 'Copy the webhook address below.')); ?></li>
                    <li><?php echo esc_html($this->admin_text('Collez-la dans votre compte Sasurf, sous Intégration → Webhook.', 'Paste it in your Sasurf account, under Integration → Webhook.')); ?></li>
                    <li><?php echo esc_html($this->admin_text('Copiez le « webhook secret » que Sasurf vous donne et collez-le dans la case rouge ci-dessous.', 'Copy the webhook secret Sasurf gives you and paste it in the red box below.')); ?></li>
                </ol>
                <div style="margin:12px 0;display:flex;gap:8px;align-items:center;flex-wrap:wrap">
                    <input readonly id="sasurf-wh-url" value="<?php echo esc_attr($callback_url); ?>" style="flex:1;min-width:260px;padding:6px;border:1px solid #ccc;border-radius:6px">
                    <button type="button" class="button" onclick="navigator.clipboard.writeText(document.getElementById('sasurf-wh-url').value)"><?php echo esc_html($this->admin_text('Copier', 'Copy')); ?></button>
                </div>
                <p><a href="<?php echo esc_url(self::PARTNER_CONSOLE_URL); ?>" target="_blank" rel="noopener"><?php echo esc_html($this->admin_text('Ouvrir mon compte Sasurf (Intégration → Webhook)', 'Open my Sasurf account (Integration → Webhook)')); ?></a></p>
                <div style="border:2px solid #DC4E5C;border-radius:10px;padding:12px">
                    <label for="sasurf-wh-secret" style="font-weight:bold;display:block;margin-bottom:6px"><?php echo esc_html($this->admin_text('Collez ici le webhook secret', 'Paste the webhook secret here')); ?></label>
                    <input type="text" id="sasurf-wh-secret" name="<?php echo esc_attr(self::CONFIG_WEBHOOK_SECRET); ?>" value="<?php echo esc_attr($secret); ?>" style="width:100%;padding:6px;border:1px solid #ccc;border-radius:6px">
                    <p style="margin:8px 0 0;color:#a0303b"><?php echo esc_html($this->admin_text('⚠ Ce n’est PAS la clé API partenaire ci-dessus. C’est le secret du webhook, distinct, fourni par votre compte Sasurf. Il est rempli automatiquement à l’enregistrement des réglages. Sans secret, tous les webhooks sont refusés.', '⚠ This is NOT the partner API key above. It is the separate webhook secret given by your Sasurf account. It is filled in automatically when you save these settings. Without a secret, every incoming webhook is refused.')); ?></p>
                </div>
            </div>
            <?php
            return (string) ob_get_clean();
        }

        /**
         * Rendu du panneau "Recent Sasurf KYC logs". Miroir de renderLogsHtml().
         *
         * @param array $logs Lignes de journal.
         * @return string
         */
        protected function render_logs_html(array $logs)
        {
            ob_start();
            ?>
            <div class="postbox" style="margin-top:24px;padding:12px;">
                <h3><?php echo esc_html($this->admin_text('Journal récent Sasurf KYC', 'Recent Sasurf KYC logs')); ?></h3>
                <?php if (!$logs) : ?>
                    <p class="description"><?php echo esc_html($this->admin_text('Aucune entrée pour le moment.', 'No logs yet.')); ?></p>
                <?php else : ?>
                    <div style="max-height:260px;overflow:auto">
                        <table class="widefat striped">
                            <thead>
                                <tr>
                                    <th><?php echo esc_html($this->admin_text('Date', 'Date')); ?></th>
                                    <th><?php echo esc_html($this->admin_text('Niveau', 'Level')); ?></th>
                                    <th><?php echo esc_html($this->admin_text('Message', 'Message')); ?></th>
                                    <th><?php echo esc_html($this->admin_text('Contexte', 'Context')); ?></th>
                                </tr>
                            </thead>
                            <tbody>
                                <?php foreach ($logs as $log) : ?>
                                    <tr>
                                        <td><?php echo esc_html((string) $log['created_at']); ?></td>
                                        <td><?php echo esc_html((string) $log['level']); ?></td>
                                        <td><?php echo esc_html((string) $log['message']); ?></td>
                                        <td><code style="white-space:pre-wrap"><?php echo esc_html((string) $log['context_json']); ?></code></td>
                                    </tr>
                                <?php endforeach; ?>
                            </tbody>
                        </table>
                    </div>
                <?php endif; ?>
            </div>
            <?php
            return (string) ob_get_clean();
        }

        // =====================================================================
        // HELPERS
        // =====================================================================

        /**
         * Le module est-il opérationnel ? (activé + clé API présente).
         * Miroir de isConfigured().
         *
         * @return bool
         */
        public function is_configured()
        {
            if (!$this->bool_option(self::CONFIG_ENABLED)) {
                return false;
            }

            return (string) get_option(self::CONFIG_API_KEY, '') !== '';
        }

        /**
         * Lit une option booléenne (acceptant 1/'1'/true).
         *
         * @param string $name Nom de l'option.
         * @return bool
         */
        protected function bool_option($name)
        {
            $value = get_option($name);

            return $value === 1 || $value === '1' || $value === true;
        }

        /** URL publique du endpoint webhook REST. */
        public function get_webhook_url()
        {
            return rest_url(self::REST_NAMESPACE . '/webhook');
        }

        /** URL publique du endpoint statut REST. */
        public function get_status_url()
        {
            return rest_url(self::REST_NAMESPACE . '/status');
        }

        /** Nom complet de la table des vérifications. */
        protected function verification_table()
        {
            global $wpdb;

            return $wpdb->prefix . 'sasurf_kyc_verification';
        }

        /** Nom complet de la table des événements webhook déjà traités. */
        protected function event_table()
        {
            global $wpdb;

            return $wpdb->prefix . 'sasurf_kyc_event';
        }

        /** Nom complet de la table de journal. */
        protected function log_table()
        {
            global $wpdb;

            return $wpdb->prefix . 'sasurf_kyc_log';
        }
    }
}

// Démarrage du plugin.
Sasurf_Kyc_Plugin::instance(__FILE__);
