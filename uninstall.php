<?php
/**
 * Désinstallation de l'extension Sasurf KYC.
 *
 * Exécuté UNIQUEMENT lors de la suppression définitive de l'extension depuis
 * l'admin WordPress (et jamais à la simple désactivation). Miroir de la méthode
 * uninstall() du module PrestaShop : supprime les options de configuration et
 * les tables créées par le plugin.
 *
 * Sécurité : ne jamais s'exécuter hors du contexte de désinstallation WordPress.
 */

if (!defined('WP_UNINSTALL_PLUGIN')) {
    exit;
}

/**
 * Supprime les options et les tables du plugin pour le site COURANT.
 * (Options et tables sont propres à chaque site d'un réseau multisite.)
 */
function sasurfkyc_uninstall_current_site()
{
    global $wpdb;

    // Suppression des options de configuration (wp_options).
    $option_names = array(
        'SASURF_KYC_API_KEY',
        'SASURF_KYC_APP_URL',
        'SASURF_KYC_SDK_URL',
        'SASURF_KYC_API_URL',
        'SASURF_KYC_WEBHOOK_SECRET',
        'SASURF_KYC_ID_SECRET',
        'SASURF_KYC_VALIDITY_DAYS',
        'SASURF_KYC_BUTTON_TEXT',
        'SASURF_KYC_ENABLED',
        'SASURF_KYC_TRIGGER_MODE',
        'SASURF_KYC_CATEGORY_IDS',
        'SASURF_KYC_SHOW_CART',
        'SASURF_KYC_SHOW_CHECKOUT',
        'SASURF_KYC_SHOW_LOGIN',
        'SASURF_KYC_SHOW_SIGNUP',
        'sasurfkyc_db_version',
    );

    foreach ($option_names as $option_name) {
        delete_option($option_name);
    }
    delete_transient('sasurfkyc_admin_notice');

    // Suppression des tables du plugin.
    $table_verification = $wpdb->prefix . 'sasurf_kyc_verification';
    $table_log          = $wpdb->prefix . 'sasurf_kyc_log';
    $table_event        = $wpdb->prefix . 'sasurf_kyc_event';

    // Les noms de tables sont construits côté serveur (préfixe fiable) : DROP direct.
    // phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.DirectDatabaseQuery.SchemaChange, WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.PreparedSQL.NotPrepared, PluginCheck.Security.DirectDB.UnescapedDBParameter
    // Reason: uninstall removes the plugin's own tables; the names come from
    // $wpdb->prefix and fixed strings only.
    $wpdb->query("DROP TABLE IF EXISTS `{$table_verification}`");
    $wpdb->query("DROP TABLE IF EXISTS `{$table_log}`");
    $wpdb->query("DROP TABLE IF EXISTS `{$table_event}`");
    // phpcs:enable
}

if (is_multisite()) {
    // Réseau multisite : chaque site a ses propres options et ses propres tables.
    $sasurfkyc_site_ids = get_sites(array('fields' => 'ids', 'number' => 0));
    foreach ($sasurfkyc_site_ids as $sasurfkyc_site_id) {
        switch_to_blog((int) $sasurfkyc_site_id);
        sasurfkyc_uninstall_current_site();
        restore_current_blog();
    }
} else {
    sasurfkyc_uninstall_current_site();
}
