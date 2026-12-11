<?php
/**
 * Which web server runs this site, and what that means for hardening.
 *
 * Three hardening toggles act only through .htaccess files. nginx and IIS
 * never read them, so on those servers the toggles do nothing: measured on
 * a headless back end under nginx, where they counted in the score while
 * protecting nothing. The family is read from SERVER_SOFTWARE and
 * remembered from administration requests, because a WP-CLI process has no
 * SERVER_SOFTWARE and must count the score the same way the screen does.
 *
 * @package LoginArmor
 * @since   2.11.0
 */

namespace LoginArmor\Support;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Server family detection and the toggles it makes inert.
 */
final class ServerSoftware {

	/** The family last seen by an administration request. Not autoloaded. */
	public const OPTION = 'login_armor_server_family';

	/** The hardening toggles that act only by writing .htaccess. */
	private const HTACCESS_TOGGLES = array( 'block_php_uploads', 'protect_system_files', 'disable_directory_listing' );

	/**
	 * The server family of this request, from SERVER_SOFTWARE.
	 *
	 * @return string apache|nginx|litespeed|iis|unknown
	 */
	public static function detect(): string {
		// phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized, WordPress.Security.ValidatedSanitizedInput.MissingUnslash -- read-only feature-detection of the server banner.
		$sw = isset( $_SERVER['SERVER_SOFTWARE'] ) ? strtolower( (string) $_SERVER['SERVER_SOFTWARE'] ) : '';
		if ( false !== strpos( $sw, 'litespeed' ) ) {
			return 'litespeed';
		}
		if ( false !== strpos( $sw, 'nginx' ) ) {
			return 'nginx';
		}
		if ( false !== strpos( $sw, 'apache' ) ) {
			return 'apache';
		}
		if ( false !== strpos( $sw, 'microsoft-iis' ) || false !== strpos( $sw, 'iis' ) ) {
			return 'iis';
		}
		return 'unknown';
	}

	/**
	 * Whether this process carries a web server banner.
	 *
	 * WP-CLI and PHP on the command line leave SERVER_SOFTWARE unset or
	 * empty. Web servers normally name themselves, PHP's built-in server
	 * included, whose banner matches no family this plugin knows. A server
	 * that sends no banner is read like a CLI process: no conclusion about
	 * a missing .htaccess, which errs toward silence, not a false alert.
	 */
	public static function has_banner(): bool {
		// phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized, WordPress.Security.ValidatedSanitizedInput.MissingUnslash -- read-only presence check of the same banner detect() classifies.
		$banner = isset( $_SERVER['SERVER_SOFTWARE'] ) ? trim( (string) $_SERVER['SERVER_SOFTWARE'] ) : '';
		return '' !== $banner;
	}

	/**
	 * admin_init: remember the family, written only when it changes.
	 * Untyped and argument-free like every callback on a core hook.
	 */
	public static function remember(): void {
		$family = self::detect();
		if ( 'unknown' === $family || get_option( self::OPTION, '' ) === $family ) {
			return;
		}
		update_option( self::OPTION, $family, false );
	}

	/**
	 * The family: this request's when it has one, else the remembered one.
	 *
	 * @return string apache|nginx|litespeed|iis|unknown
	 */
	public static function family(): string {
		$family = self::detect();
		if ( 'unknown' !== $family ) {
			return $family;
		}
		$stored = (string) get_option( self::OPTION, '' );
		return in_array( $stored, array( 'apache', 'nginx', 'litespeed', 'iis' ), true ) ? $stored : 'unknown';
	}

	/**
	 * Hardening toggles that do nothing on this server.
	 *
	 * @return string[]
	 */
	public static function inert_toggles(): array {
		return in_array( self::family(), array( 'nginx', 'iis' ), true ) ? self::HTACCESS_TOGGLES : array();
	}

	/**
	 * The nginx directive doing what a .htaccess toggle does, '' for any
	 * other toggle. Paths come from the site itself, so a Bedrock layout or
	 * a WordPress in a subdirectory gets its own.
	 *
	 * @param string $key Hardening toggle key.
	 */
	public static function nginx_rule( string $key ): string {
		switch ( $key ) {
			case 'block_php_uploads':
				$upload = function_exists( 'wp_get_upload_dir' ) ? wp_get_upload_dir() : array();
				$path   = (string) wp_parse_url( (string) ( $upload['baseurl'] ?? '' ), PHP_URL_PATH );
				// On a multisite, every site's files live below the network's base.
				$path = rtrim( (string) preg_replace( '#/sites/\d+/?$#', '', $path ), '/' );
				if ( '' === $path ) {
					$path = '/wp-content/uploads';
				}
				return 'location ~* ^' . self::nginx_regex_path( $path ) . '/.*\.php$ { deny all; }';
			case 'protect_system_files':
				return 'location ~* /(readme\.html|license\.txt|wp-config-sample\.php)$ { deny all; }';
			case 'disable_directory_listing':
				return 'autoindex off;';
		}
		return '';
	}

	/** A URL path escaped for an nginx regular expression. */
	private static function nginx_regex_path( string $path ): string {
		// nginx matches the decoded URI. Hex escapes keep each literal byte
		// inside one configuration token, including spaces and semicolons.
		return (string) preg_replace_callback(
			'~[^a-zA-Z0-9/_-]~',
			static fn( array $match ): string => '\x' . bin2hex( $match[0] ),
			rawurldecode( $path )
		);
	}
}
