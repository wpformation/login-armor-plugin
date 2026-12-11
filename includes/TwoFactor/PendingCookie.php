<?php
/**
 * Pending-2FA verification cookie.
 *
 * Replaces the 64-hex token previously transmitted via the URL query string
 * (?login-armor-2fa=verify&token=<64hex>). The cookie carries an HMAC-signed
 * payload bound to the user_id, the random token and an expiry timestamp; the
 * matching transient is keyed on sha256($token) so the clear token never
 * appears in wp_options.
 *
 * Security boundaries enforced:
 *   1. Cookie signing uses hash_hmac with wp_salt('auth'). Rotating AUTH_KEY
 *      or AUTH_SALT automatically invalidates every pending cookie.
 *   2. All equality checks on signatures use hash_equals (constant-time).
 *   3. SameSite=Strict prevents the cookie from being sent on any cross-site
 *      navigation (the pending-2FA flow has no legitimate cross-site need).
 *   4. Cookie path is the path of the login address the 2FA redirect uses
 *      when Hide Login is active, else COOKIEPATH (the WP install directory).
 *
 * @package LoginArmor\TwoFactor
 * @since   2.1.0
 */

namespace LoginArmor\TwoFactor;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class PendingCookie {

	/** @var string Cookie name. */
	public const COOKIE_NAME = 'la_2fa_pending';

	/** @var int Cookie/transient TTL in seconds, mirrors TwoFactor::TOKEN_TTL. */
	public const TTL = 600;

	/**
	 * Mint the cookie. Call AFTER the transient is stored under the hashed key.
	 *
	 * @param int    $user_id WordPress user ID pending verification.
	 * @param string $token   The 64-hex token (clear): handed to the browser only.
	 */
	public static function mint( int $user_id, string $token ): void {
		$expires_at = time() + self::TTL;
		$value      = self::sign( $user_id, $token, $expires_at );

		setcookie(
			self::COOKIE_NAME,
			$value,
			[
				'expires'  => $expires_at,
				'path'     => self::get_path(),
				'domain'   => COOKIE_DOMAIN,
				'secure'   => is_ssl(),
				'httponly' => true,
				'samesite' => 'Strict',
			]
		);
	}

	/**
	 * Read the cookie. Returns parsed payload if present + signed + unexpired.
	 *
	 * @return array{user_id:int,token:string}|null
	 */
	public static function read(): ?array {
		if ( empty( $_COOKIE[ self::COOKIE_NAME ] ) ) {
			return null;
		}
		$raw    = sanitize_text_field( wp_unslash( (string) $_COOKIE[ self::COOKIE_NAME ] ) );
		$parsed = self::parse_cookie( $raw );
		if ( null === $parsed ) {
			return null;
		}
		if ( $parsed['expires_at'] <= time() ) {
			return null;
		}
		$expected = self::compute_signature( $parsed['user_id'], $parsed['token'], $parsed['expires_at'] );
		if ( ! hash_equals( $expected, $parsed['signature'] ) ) {
			return null;
		}
		return [
			'user_id' => $parsed['user_id'],
			'token'   => $parsed['token'],
		];
	}

	/**
	 * Clear the cookie. Call after consume_token, after MAX_FAILURES, on wp_login_failed.
	 */
	public static function clear(): void {
		setcookie(
			self::COOKIE_NAME,
			'',
			[
				'expires'  => time() - 3600,
				'path'     => self::get_path(),
				'domain'   => COOKIE_DOMAIN,
				'secure'   => is_ssl(),
				'httponly' => true,
				'samesite' => 'Strict',
			]
		);
		unset( $_COOKIE[ self::COOKIE_NAME ] );
	}

	/**
	 * Compute the cookie path.
	 *
	 * When Hide Login is really serving the hidden address, the path is the
	 * path of `HideLogin::get_login_url()`: that is the address
	 * `intercept_login()` redirects to. Pretty permalinks at the root give
	 * `/<slug>`. A site in a subdirectory gives `/blog/<slug>` (pretty) or
	 * `/blog` (plain). Plain permalinks at the root give `/`, because the
	 * verify screen is `/?<slug>&login-armor-2fa=verify` and a cookie scoped
	 * to `/<slug>` is never sent there (RFC 6265 §5.1.4).
	 *
	 * The path has no trailing slash, except the root `/` which rtrim would
	 * erase. V2.1.13: RFC 6265 §5.1.4 matches a cookie-path that is a strict
	 * prefix of the request-path when the next byte is `/`. So `/<slug>`
	 * matches `/<slug>`, `/<slug>/` and `/<slug>/...`, and does not match
	 * `/<slug>XYZ`. `/<slug>/` (the V2.1.12 default) missed a bare `/<slug>`,
	 * which is what `HideLogin::handle_loaded()` emits when the permalink
	 * structure does not end with `/`. The pending cookie was then dropped
	 * and verification bounced. Reported by Alexandre Puy on dumouriez.com
	 * 2026-05-11 (permalink `/%postname%`).
	 *
	 * Hide Login inactive, or standing down beside an exclusive plugin:
	 * COOKIEPATH, as before. The login form is not under the slug.
	 */
	public static function get_path(): string {
		// 2.10.0: is_active(), not is_enabled(): while Hide Login stands down
		// beside an exclusive plugin, the login form is not under the slug.
		if ( class_exists( '\\LoginArmor\\HideLogin' ) && \LoginArmor\HideLogin::is_active() ) {
			$parsed = wp_parse_url( \LoginArmor\HideLogin::get_login_url(), PHP_URL_PATH );
			$path   = is_string( $parsed ) ? $parsed : '';
			$path   = rtrim( $path, '/' );
			if ( '' === $path ) {
				return '/';
			}
			return $path;
		}
		return defined( 'COOKIEPATH' ) && COOKIEPATH !== '' ? COOKIEPATH : '/';
	}

	/**
	 * Build the signed cookie value. Format: <user_id>.<token>.<expires>.<signature>.
	 * Dots are non-hex/non-base64, so they cleanly separate the three numeric/hex segments.
	 */
	private static function sign( int $user_id, string $token, int $expires_at ): string {
		$signature = self::compute_signature( $user_id, $token, $expires_at );
		return $user_id . '.' . $token . '.' . $expires_at . '.' . $signature;
	}

	private static function compute_signature( int $user_id, string $token, int $expires_at ): string {
		return hash_hmac( 'sha256', $user_id . '|' . $token . '|' . $expires_at, wp_salt( 'auth' ) );
	}

	/**
	 * Parse and structurally validate the raw cookie value.
	 *
	 * @return array{user_id:int,token:string,expires_at:int,signature:string}|null
	 */
	private static function parse_cookie( string $raw ): ?array {
		$parts = explode( '.', $raw );
		if ( 4 !== count( $parts ) ) {
			return null;
		}
		[ $user_id_raw, $token, $expires_raw, $signature ] = $parts;
		if (
			! ctype_digit( $user_id_raw )
			|| ! preg_match( '/^[a-f0-9]{64}$/', $token )
			|| ! ctype_digit( $expires_raw )
			|| ! preg_match( '/^[a-f0-9]{64}$/', $signature )
		) {
			return null;
		}
		return [
			'user_id'    => (int) $user_id_raw,
			'token'      => $token,
			'expires_at' => (int) $expires_raw,
			'signature'  => $signature,
		];
	}

	// ── Test helpers (only active when LOGIN_ARMOR_TESTING is defined) ──

	/**
	 * @internal Public only when LOGIN_ARMOR_TESTING is defined.
	 */
	public static function testing_build( int $user_id, string $token, int $expires_at ): string {
		if ( ! defined( 'LOGIN_ARMOR_TESTING' ) || ! LOGIN_ARMOR_TESTING ) {
			return '';
		}
		return self::sign( $user_id, $token, $expires_at );
	}

	// 2.8.0: testing_parse() is gone. It was a copy of the signature check of
	// read(), reachable only from tests, and no test called it: the suite
	// tests read() itself now, with a forged signature of the right shape.
}
