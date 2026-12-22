=== SASURF ===
Contributors: m3games
Tags: identity verification, age verification, kyc, woocommerce, id verification
Requires at least: 5.6
Tested up to: 7.1
Requires PHP: 7.2
Stable tag: 0.1.15
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Identity and age verification for WooCommerce. Buyers verify with SASURF (live selfie, ID document, face match) before they can pay.

== Description ==

SASURF adds identity and age verification (KYC) to your WooCommerce checkout. Until the buyer has passed the check, the payment methods are hidden and the order is refused, on the classic checkout and on the block checkout.

The buyer clicks the verification button shown in the cart or at checkout. A SASURF verification window opens and guides the buyer through the steps required by your verification level. When SASURF confirms the result, payment unlocks.

**Verification levels**

You choose the level in the SASURF partner console, on the application linked to your API key. The levels available depend on your SASURF plan.

* Level 1: live selfie. SASURF estimates the buyer's age from their face.
* Level 2: ID document. SASURF reads the document and the date of birth on it.
* Level 3: ID document and live selfie. SASURF also checks that the face matches the photo on the document.
* Level 4: level 3 plus a manual review by the SASURF team.

At levels 1 to 3, a check only succeeds if the buyer is 18 or over.

**Features**

* Blocks payment until the verification succeeds (classic and block checkout).
* Check every cart, or only carts that contain products from the categories you choose (sub-categories included).
* Choose where the verification block is shown: cart, checkout, login form, sign-up form.
* Logged-in customers who passed the check stay verified for the number of days you choose (365 by default).
* The shop's webhook address is registered with SASURF automatically when you save the settings, and the webhook secret is filled in for you.
* Every result sent by SASURF is checked with an HMAC-SHA256 signature before it is accepted.
* Settings page in English and French, with a recent activity log.

**Requirements**

* WooCommerce.
* A SASURF partner account and the API key of one of your SASURF applications. Create the account at [partners.kyc.m3.games](https://partners.kyc.m3.games).

== External services ==

This plugin connects your shop to the SASURF identity and age verification service. It does nothing until you enter a SASURF API key.

**SASURF API (api.kyc.m3.games)**

* When: when you save the plugin settings with an API key (and once at activation if the plugin was downloaded pre-configured from the SASURF partner console).
* What is sent: your SASURF API key and the address of your shop's webhook endpoint (`/wp-json/sasurfkyc/v1/webhook`).
* Why: so that SASURF can send the verification results to your shop. SASURF answers with the webhook secret used to sign those results.

**SASURF verification script and window (app.kyc.m3.games)**

* When: on the cart, checkout, login and sign-up pages where the verification block is shown, and only when the cart is subject to the check.
* What is loaded: the SASURF script `https://app.kyc.m3.games/sdk.js`, in the buyer's browser.
* What is sent: your SASURF API key and a reference for the buyer's cart (for a logged-in customer it contains their WordPress customer number; no name or e-mail address is sent by the plugin). When the buyer starts the check, the SASURF window collects, depending on your level, a live selfie and photos of an ID document. These are sent to and processed by SASURF, not by your shop.
* Why: to verify the buyer's identity and age.

**Verification results sent to your shop**

SASURF sends the result of each check to your shop's webhook endpoint: whether it succeeded, the level reached, which checks passed, and the data fields you chose to receive in the SASURF partner console. Depending on your level and your choice, these fields can include the buyer's IP address, the cart reference, whether the buyer is an adult and, from level 2, the name, date of birth and details read from the ID document. The plugin stores each successful result, with these fields, in its own database table so that payment can be unlocked. Select only the fields you need.

SASURF privacy policy: [https://app.kyc.m3.games/privacy](https://app.kyc.m3.games/privacy)

**Cookie**

For visitors who are not logged in and have no WooCommerce session yet, the plugin sets a cookie named `sasurf_kyc_visitor` (random value, one year) to recognise the same cart between pages.

== Installation ==

1. Install and activate WooCommerce.
2. Install SASURF from Plugins > Add New, then activate it.
3. Create a SASURF partner account at [partners.kyc.m3.games](https://partners.kyc.m3.games), create an application, choose its verification level and copy its API key.
4. Go to WooCommerce > SASURF, paste the API key, check that "Enable module" is ticked and save. The webhook is registered automatically.
5. Choose when to ask for the verification (all carts or selected categories) and where to show it.

== Frequently Asked Questions ==

= Do I need a SASURF account? =

Yes. The plugin uses the SASURF service to verify the buyer. Without an API key it does nothing.

= Is it only an age check? =

No. Level 1 is an age check from a live selfie. Levels 2 to 4 verify the buyer's identity with an ID document, and from level 3 a face match with the document photo.

= Where do I choose the verification level? =

In the SASURF partner console, on the application whose API key you use.

= Does it work with the block checkout? =

Yes. The order is refused on both the classic checkout and the block (Store API) checkout until the buyer is verified.

= What happens when I uninstall the plugin? =

Deleting the plugin removes its settings and its database tables (verification statuses and results, activity log and processed webhook events).

== Changelog ==

= 0.1.15 =
* Security: the public status endpoint no longer accepts log messages from the browser, so visitors cannot write to the activity log.
* The status endpoint now checks its parameters against a schema.

= 0.1.14 =
* Plugin renamed SASURF, for identity and age verification.
* Default service addresses now point to the live SASURF platform (kyc.m3.games).
* Link to the SASURF partner console on the settings page.
* English plugin description, readme for WordPress.org.

= 0.1.13 =
* Longer API keys accepted.
