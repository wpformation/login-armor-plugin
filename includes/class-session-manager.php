<?php
/**
 * Session Manager module.
 *
 * Opt-in control over authenticated sessions:
 *
 * - **Idle timeout**: log an account out after a configurable period of
 *   inactivity, measured on page loads, user-initiated AJAX actions and
 *   REST writes such as editor saves. Background traffic (heartbeat, REST
 *   reads, live collaboration sync) never keeps a session alive. Expired
 *   sessions are refused on admin-ajax.php and the REST API too.
 *
 * - **Maximum session lifetime**: cap how long a login cookie stays valid
 *   via the core `auth_cookie_expiration` filter, independent of "remember
 *   me".
 *
 * - **Single active session**: when on, logging in from a new device
 *   revokes every other session for that account (one-device enforcement),
 *   using the core {@see \WP_Session_Tokens} API.
 *
 * - **Log out other devices**: an on-demand action that destroys every
 *   session except the current one.
 *
 * Consistent with the rest of the plugin: every behaviour is off until an
 * admin enables the module, the constructor early-returns when disabled,
 * and session destruction rides entirely on the public WP_Session_Tokens
 * API (no reliance on core-internal meta layout).
 *
 * @package LoginArmor
 * @since   2.3.0
 */

namespace LoginArmor;

// Exit if accessed directly.
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Handles authenticated session policy.
 */
class SessionManager {

	public const OPTION_KEY = 'login_armor_session';

	/** User meta: unix timestamp of last observed activity (idle tracking). */
	public const META_LAST_ACTIVE = 'login_armor_last_active';

	/** Throttle: only rewrite the activity stamp once per this many seconds. */
	private const ACTIVITY_THROTTLE = 60;

	/**
	 * Default settings (module off).
	 *
	 * @var array<string, bool|int>
	 */
	private const DEFAULTS = [
		'enabled'           => false,
		'idle_timeout_min'  => 0,  // 0 = no idle timeout.
		'max_lifetime_hours' => 0, // 0 = leave WordPress default.
		'single_session'    => false,
	];

	/**
	 * Token of the session created during the current login request,
	 * captured from `set_logged_in_cookie` (the cookie is not yet readable
	 * from $_COOKIE on the login request itself).
	 *
	 * @var string
	 */
	private string $new_login_token = '';

	/** Compte inactif mis hors connexion pendant la résolution de la route. */
	private int $idle_cookie_user = 0;

	/**
	 * Constructor. Registers hooks only when the module is enabled.
	 */
	public function __construct() {
		if ( ! self::is_enabled() ) {
			return;
		}

		$settings = self::get_settings();

		if ( (int) $settings['idle_timeout_min'] > 0 ) {
			add_action( 'init', [ $this, 'enforce_idle_timeout' ], 1 );
			add_action( 'parse_request', [ $this, 'check_routed_page' ], 0 );
			add_filter( 'rest_authentication_errors', [ $this, 'prepare_rest_cookie' ], 99 );
			add_filter( 'rest_authentication_errors', [ $this, 'check_rest_idle' ], 101 );
			// 2.7.8 - a login is activity. set_logged_in_cookie fires on the
			// password login and on the two-factor login alike.
			add_action( 'set_logged_in_cookie', [ $this, 'mark_login_activity' ], 10, 6 );
		}

		if ( (int) $settings['max_lifetime_hours'] > 0 ) {
			add_filter( 'auth_cookie_expiration', [ $this, 'cap_cookie_lifetime' ], 50, 3 );
		}

		if ( ! empty( $settings['single_session'] ) ) {
			// Capture the freshly-created session token, then revoke the
			// others once the login is finalised.
			add_action( 'set_logged_in_cookie', [ $this, 'capture_login_token' ], 10, 6 );
			add_action( 'wp_login', [ $this, 'enforce_single_session' ], 100, 2 );
		}
	}

	/**
	 * Whether the module is enabled.
	 */
	public static function is_enabled(): bool {
		return ! empty( self::get_settings()['enabled'] );
	}

	/**
	 * Resolved settings merged with defaults.
	 *
	 * @return array<string, bool|int>
	 */
	public static function get_settings(): array {
		$stored = get_option( self::OPTION_KEY, [] );
		if ( ! is_array( $stored ) ) {
			$stored = [];
		}
		return array_merge( self::DEFAULTS, $stored );
	}

	/**
	 * Sanitize and persist settings from the admin form.
	 *
	 * @param array<string, mixed> $input Raw form input.
	 */
	public static function save_settings( array $input ): void {
		$clean = [
			'enabled'            => ! empty( $input['enabled'] ),
			'idle_timeout_min'   => max( 0, min( 1440, (int) ( $input['idle_timeout_min'] ?? 0 ) ) ),
			'max_lifetime_hours' => max( 0, min( 8760, (int) ( $input['max_lifetime_hours'] ?? 0 ) ) ),
			'single_session'     => ! empty( $input['single_session'] ),
		];
		update_option( self::OPTION_KEY, $clean, false );
	}

	// ------------------------------------------------------------------
	// Idle timeout
	// ------------------------------------------------------------------

	/**
	 * Log out an account that has been idle longer than the configured
	 * window. Direct scripts, admin-ajax.php and the hidden login address run
	 * on init. For the other requests, the front controller has not resolved
	 * REST at this point, even on /wp-json/.
	 *
	 * Audit of 2026-11-16. Until then every AJAX request returned before the
	 * check, so a session past its window stayed usable through
	 * admin-ajax.php until the next page load: from a tab left open, with the
	 * nonces of the page, it could even switch the idle timeout off
	 * (login_armor_disable_session, login_armor_save_session). An expired
	 * session is now logged out on AJAX too, and refused without a redirect
	 * (see refuse_idle_ajax()).
	 *
	 * A page load, an AJAX action someone asked for and a REST write such
	 * as a block editor save count as activity. check_rest_idle() handles
	 * cookie-authenticated writes after core checks the nonce. REST reads
	 * and background traffic never keep an unattended tab alive (see
	 * PASSIVE_AJAX_ACTIONS and PASSIVE_REST_ROUTES). Passive traffic starts the
	 * clock when the account has no stamp yet, which is not prolonging it.
	 * This does not weaken the timeout against someone holding the cookie:
	 * a page load has always been enough to refresh the stamp.
	 */
	public function enforce_idle_timeout(): void {
		// wp-blog-header.php pose ce témoin avant wp-load.php. Attendre la
		// route réelle évite de renouveler un cookie REST ou de répondre en HTML.
		// HideLogin sert l'adresse masquée dès wp_loaded, sans parse_request :
		// elle se contrôle ici, comme un accès direct à wp-login.php.
		if ( ! empty( $GLOBALS['wp_did_header'] ) && ! is_admin() && ! wp_doing_ajax() && 'wp-login.php' !== ( $GLOBALS['pagenow'] ?? '' ) ) {
			// Les autres rappels init et wp_loaded ne doivent pas hériter des
			// droits d'une session périmée en attendant parse_request.
			if ( is_user_logged_in() && true === ( $GLOBALS['wp_rest_auth_cookie'] ?? null ) && null === rest_get_authenticated_app_password() ) {
				$id   = get_current_user_id();
				$last = (int) get_user_meta( $id, self::META_LAST_ACTIVE, true );
				if ( self::is_idle( $last, time() ) ) {
					$this->idle_cookie_user = $id;
					wp_set_current_user( 0 );
				}
			}
			return;
		}
		$this->check_page_idle();
	}

	/** Avant rest_api_loaded(), une page ordinaire reste une activité. */
	public function check_routed_page( $wp = null ): void {
		if ( ! empty( $GLOBALS['wp_did_header'] ) && is_object( $wp ) && empty( $wp->query_vars['rest_route'] ) ) {
			$this->revalidate_idle_cookie();
			$this->check_page_idle();
		}
	}

	/** Rendre le cookie au vérificateur de nonce du cœur, uniquement sur l'API HTTP. */
	public function prepare_rest_cookie( $result = null ) {
		if ( null === $result && wp_is_serving_rest_request() ) {
			$this->revalidate_idle_cookie();
		}
		return $result;
	}

	/** Ne jamais restaurer une identité à partir du seul identifiant mémorisé. */
	private function revalidate_idle_cookie(): void {
		$id = $this->idle_cookie_user;
		$this->idle_cookie_user = 0;
		if ( $id > 0 && 0 === get_current_user_id() && wp_validate_auth_cookie( '', 'logged_in' ) === $id ) {
			wp_set_current_user( $id );
		}
	}

	/** Après rest_cookie_check_errors() à 100, sans toucher aux autres authentifications. */
	public function check_rest_idle( $result = null ) {
		if ( true !== $result || ! wp_is_serving_rest_request() || true !== ( $GLOBALS['wp_rest_auth_cookie'] ?? null )
			|| ! is_user_logged_in() || null !== rest_get_authenticated_app_password() ) {
			return $result;
		}
		if ( ! self::expire_if_idle( self::is_passive_rest_request() ) ) {
			return $result;
		}
		return new \WP_Error(
			'login_armor_idle',
			__( 'Your session has expired after a period of inactivity. Reload the page and log in again.', 'login-armor' ),
			[ 'status' => 401 ]
		);
	}

	/** Les pages et AJAX conservent leurs réponses respectives. */
	private function check_page_idle(): void {
		if ( ! is_user_logged_in() ) {
			return;
		}
		if ( ( defined( 'DOING_CRON' ) && DOING_CRON )
			|| ( defined( 'WP_CLI' ) && \WP_CLI )
			|| ( defined( 'REST_REQUEST' ) && REST_REQUEST )
			|| ( defined( 'XMLRPC_REQUEST' ) && XMLRPC_REQUEST ) ) {
			return;
		}

		$ajax   = wp_doing_ajax();
		$action = $ajax ? self::ajax_action() : '';
		if ( ! self::expire_if_idle( $ajax && self::is_passive_ajax_action( $action ) ) ) {
			return;
		}
		if ( $ajax ) {
			self::refuse_idle_ajax( $action );
			return;
		}
		wp_safe_redirect( add_query_arg( 'login_armor_idle', '1', wp_login_url() ) );
		exit;
	}

	private static function is_idle( int $last, int $now ): bool {
		$idle = (int) self::get_settings()['idle_timeout_min'] * MINUTE_IN_SECONDS;
		return $idle > 0 && $last > 0 && ( $now - $last ) > $idle;
	}

	/** Horloge commune au compte. Le trafic passif peut uniquement la démarrer. */
	private static function expire_if_idle( bool $passive ): bool {
		if ( (int) self::get_settings()['idle_timeout_min'] <= 0 ) {
			return false;
		}
		$user_id = get_current_user_id();
		$now     = time();
		$last    = (int) get_user_meta( $user_id, self::META_LAST_ACTIVE, true );

		if ( self::is_idle( $last, $now ) ) {
			// Idle activity is shared by the account, not a browser token. Revoking
			// only this request would let another stale session recreate the stamp.
			\WP_Session_Tokens::get_instance( $user_id )->destroy_all();
			delete_user_meta( $user_id, self::META_LAST_ACTIVE );
			wp_logout();
			return true;
		}

		if ( $last <= 0 || ( ! $passive && ( $now - $last ) >= self::ACTIVITY_THROTTLE ) ) {
			update_user_meta( $user_id, self::META_LAST_ACTIVE, $now );
		}
		return false;
	}

	/** Background REST writes, filterable through login_armor_idle_passive_rest_routes. */
	private const PASSIVE_REST_ROUTES = [
		'/wp-sync/', // Core real-time collaboration.
	];

	/** Only writes outside background routes count as REST activity. */
	private static function is_passive_rest_request(): bool {
		// Match WP_REST_Server::serve_request(): the query override takes precedence.
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended, WordPress.Security.ValidatedSanitizedInput.MissingUnslash, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Core checked the nonce. Only the exact methods below count.
		$method = $_GET['_method'] ?? $_SERVER['HTTP_X_HTTP_METHOD_OVERRIDE'] ?? $_SERVER['REQUEST_METHOD'] ?? '';
		if ( ! is_string( $method ) || ! in_array( strtoupper( $method ), [ 'POST', 'PUT', 'PATCH', 'DELETE' ], true ) ) {
			return true;
		}

		$route = $GLOBALS['wp']->query_vars['rest_route'] ?? '';
		/**
		 * Filters the REST routes that never count as activity for the idle timeout.
		 *
		 * @param string[] $routes Case-insensitive route prefixes with a leading slash, e.g. /wp-sync/.
		 */
		$passive = (array) apply_filters( 'login_armor_idle_passive_rest_routes', self::PASSIVE_REST_ROUTES );
		foreach ( $passive as $prefix ) {
			if ( is_string( $prefix ) && '' !== $prefix && 0 === stripos( $route, $prefix ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * AJAX actions sent without anyone asking. They never count as activity.
	 *
	 * Filterable through `login_armor_idle_passive_ajax_actions`, for a
	 * plugin whose screen polls admin-ajax.php on a timer.
	 */
	private const PASSIVE_AJAX_ACTIONS = [
		'heartbeat',                 // Core, on every admin screen, every 15 to 120 seconds.
		'login_armor_overview_data', // Live feed of the Overview tab, every 10 seconds.
		'login_armor_pow_challenge', // Bot-challenge refresh of a form left open.
	];

	/**
	 * The admin-ajax.php action of this request, normalised.
	 *
	 * Read to classify the request, never to act on it. sanitize_key() folds
	 * case, so a variant can only be classed as passive more often, which
	 * never extends a session.
	 */
	private static function ajax_action(): string {
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended, WordPress.Security.ValidatedSanitizedInput.MissingUnslash, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Classification only, nothing is changed from it; unslashed and sanitized on the next line, once is_string() holds.
		$raw = $_REQUEST['action'] ?? '';
		return is_string( $raw ) ? sanitize_key( wp_unslash( $raw ) ) : '';
	}

	/**
	 * Whether an AJAX action is background traffic.
	 *
	 * @param string $action Normalised action name.
	 */
	private static function is_passive_ajax_action( string $action ): bool {
		/**
		 * Filters the AJAX actions that never count as activity for the idle timeout.
		 *
		 * @param string[] $actions Action names, as sent to admin-ajax.php.
		 */
		$passive = (array) apply_filters( 'login_armor_idle_passive_ajax_actions', self::PASSIVE_AJAX_ACTIONS );
		return in_array( $action, array_map( 'strval', array_filter( $passive, 'is_scalar' ) ), true );
	}

	/**
	 * Refuse an AJAX request whose session has just been logged out for inactivity.
	 *
	 * The heartbeat is handed back to core as a visitor's: with the current
	 * user reset, admin-ajax.php runs wp_ajax_nopriv_heartbeat, whose
	 * `heartbeat_nopriv_send` filter wp_auth_check() reports the session as
	 * gone, and the admin screen opens its login dialog (WordPress 7.1.3,
	 * wp-includes/default-filters.php and wp-admin/admin-ajax.php). Any other
	 * action gets a JSON error with status 401, never a login page in place
	 * of the JSON its script expects. No privileged callback runs either way.
	 *
	 * @param string $action Normalised action name.
	 */
	private static function refuse_idle_ajax( string $action ): void {
		// wp_logout() already does this (WordPress 7.1.3); repeated so that
		// admin-ajax.php can never route this request as the logged-out user.
		wp_set_current_user( 0 );
		if ( 'heartbeat' === $action ) {
			return;
		}
		$notice = __( 'Your session has expired after a period of inactivity. Reload the page and log in again.', 'login-armor' );
		wp_send_json_error(
			array(
				'code'    => 'login_armor_idle',
				'message' => $notice,
				'notice'  => $notice,
			),
			401
		);
	}

	/**
	 * A login counts as activity: reset the account's stamp when a new login
	 * cookie is issued.
	 *
	 * 2.7.8. The stamp belongs to the account, not to a session, and only page
	 * loads refreshed it. An administrator who came back after a break longer
	 * than the window and signed in again kept the stamp of the previous
	 * visit, and enforce_idle_timeout() logged the new session out on the
	 * first page after the login screen. The second attempt worked, because
	 * that logout deletes the stamp.
	 *
	 * Parameters untyped with defaults: a third-party plugin re-firing
	 * `set_logged_in_cookie` with fewer args must not fatal cookie setting.
	 *
	 * @param mixed $logged_in_cookie The logged-in cookie value (unused).
	 * @param mixed $expire           Unix expire time (unused).
	 * @param mixed $expiration       Cookie expiration in seconds (unused).
	 * @param mixed $user_id          User the cookie is for (expected int).
	 * @param mixed $scheme           Cookie scheme (unused).
	 * @param mixed $token            Session token (unused).
	 */
	public function mark_login_activity( $logged_in_cookie = '', $expire = 0, $expiration = 0, $user_id = 0, $scheme = '', $token = '' ): void {
		if ( ! is_numeric( $user_id ) || (int) $user_id <= 0 ) {
			return;
		}
		update_user_meta( (int) $user_id, self::META_LAST_ACTIVE, time() );
	}

	// ------------------------------------------------------------------
	// Maximum session lifetime
	// ------------------------------------------------------------------

	/**
	 * Cap the login cookie lifetime to the configured maximum.
	 *
	 * Parameters untyped with defaults and the return hint removed: WP core
	 * does not enforce filter callback types; a non-numeric $length from a
	 * third-party filter is passed through untouched.
	 *
	 * @param mixed $length   Default expiration length in seconds (expected int).
	 * @param mixed $user_id  User the cookie is for (unused).
	 * @param mixed $remember Whether "remember me" was checked (unused: the cap applies either way).
	 * @return mixed
	 */
	public function cap_cookie_lifetime( $length = 0, $user_id = 0, $remember = false ) {
		if ( ! is_numeric( $length ) ) {
			return $length;
		}
		$max = (int) self::get_settings()['max_lifetime_hours'] * HOUR_IN_SECONDS;
		if ( $max <= 0 ) {
			return (int) $length;
		}
		return min( (int) $length, $max );
	}

	// ------------------------------------------------------------------
	// Single active session
	// ------------------------------------------------------------------

	/**
	 * Capture the token of the session created on this login request.
	 *
	 * Parameters untyped with defaults: a third-party plugin re-firing
	 * `set_logged_in_cookie` with fewer args must not fatal cookie setting.
	 *
	 * @param mixed $logged_in_cookie The logged-in cookie value (unused).
	 * @param mixed $expire           Unix expire time (unused).
	 * @param mixed $expiration       Cookie expiration in seconds (unused).
	 * @param mixed $user_id          User ID (unused).
	 * @param mixed $scheme           Cookie scheme (unused).
	 * @param mixed $token            Session token for the new session (expected string).
	 */
	public function capture_login_token( $logged_in_cookie = '', $expire = 0, $expiration = 0, $user_id = 0, $scheme = '', $token = '' ): void {
		$this->new_login_token = is_scalar( $token ) ? (string) $token : '';
	}

	/**
	 * On login, revoke every session except the one just created, so an
	 * account can only be active on a single device at a time.
	 *
	 * Parameters untyped with defaults: many plugins re-fire `wp_login` with
	 * a single argument; when $user is missing we resolve it from
	 * $user_login so the single-session policy still applies.
	 *
	 * @param mixed $user_login The user login (expected string).
	 * @param mixed $user       The user object (expected WP_User).
	 */
	public function enforce_single_session( $user_login = '', $user = null ): void {
		// 2.7.0 - safe mode pauses the policy. Signing in from a second device
		// while trying to recover a site is exactly what an administrator does
		// in that situation, and having the first session revoked under them
		// turns a recovery into a loop.
		if ( LoginArmor::is_safe_mode() ) {
			return;
		}

		if ( ! $user instanceof \WP_User && is_string( $user_login ) && '' !== $user_login ) {
			$user = get_user_by( 'login', $user_login );
		}
		if ( ! $user instanceof \WP_User || '' === $this->new_login_token ) {
			return;
		}
		$manager = \WP_Session_Tokens::get_instance( $user->ID );
		$manager->destroy_others( $this->new_login_token );

		if ( class_exists( '\LoginArmor\ActivityLog\ActivityLog' ) ) {
			/**
			 * Fires after Login Armor revokes other sessions on a single-session login.
			 *
			 * @param int $user_id The user whose other sessions were revoked.
			 */
			do_action( 'login_armor_other_sessions_revoked', $user->ID );
		}
	}

	/**
	 * Destroy every session for a user except the current one. Used by the
	 * "log out other devices" admin action.
	 *
	 * @param int $user_id User whose other sessions to destroy.
	 * @return bool True when a current session token was found and others were destroyed.
	 */
	public static function logout_other_devices( int $user_id ): bool {
		$token = wp_get_session_token();
		if ( '' === $token ) {
			return false;
		}
		\WP_Session_Tokens::get_instance( $user_id )->destroy_others( $token );
		return true;
	}

	/**
	 * Count the active sessions for a user, for admin surfacing.
	 *
	 * @param int $user_id User to count sessions for.
	 */
	public static function active_session_count( int $user_id ): int {
		return count( \WP_Session_Tokens::get_instance( $user_id )->get_all() );
	}
}
