<?php
/**
 * One address or one CIDR range, IPv4 and IPv6.
 *
 * Shared by the firewall allowlist and, since 2.11.0, the login safelist:
 * an administrator's IPv6 address changes every day inside one prefix, so a
 * safelist of exact addresses could not hold it.
 *
 * IPv4 also travels written in IPv6: a dual-stack socket hands PHP
 * ::ffff:a.b.c.d. An IPv4-mapped client is therefore matched as the IPv4
 * address it is, and a range that embeds IPv4 addresses (::ffff:0:0/96,
 * ::/96, 64:ff9b::/96, or anything containing them such as ::/48) is judged
 * by the IPv4 width it covers: ::ffff:0:0/96 is the whole IPv4 Internet.
 *
 * @package LoginArmor
 * @since   2.11.0
 */

namespace LoginArmor\Support;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Address and range matching, and the validation of one entry.
 */
final class IpRange {

	/** Préfixes NAT64 binaires, 64:ff9b::/96 et 64:ff9b:1::/48 (RFC 8215). */
	private const NAT64_WELL_KNOWN = "\x00\x64\xff\x9b\0\0\0\0\0\0\0\0";
	private const NAT64_LOCAL      = "\x00\x64\xff\x9b\x00\x01";

	/**
	 * Huit octets communs aux quotas IPv6. Les adresses NAT64 et celles à
	 * préfixe nul (dont les IPv4 mappées) conservent un compteur individuel.
	 */
	public static function rate_prefix( string $ip ): ?string {
		$packed = false !== filter_var( $ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6 ) ? inet_pton( $ip ) : false;
		if ( false === $packed || str_starts_with( $packed, self::NAT64_WELL_KNOWN ) || str_starts_with( $packed, self::NAT64_LOCAL ) ) {
			return null;
		}
		$prefix = substr( $packed, 0, 8 );
		return str_repeat( "\0", 8 ) === $prefix ? null : $prefix;
	}

	/**
	 * The 96-bit IPv6 prefixes that carry an IPv4 address in their last 32
	 * bits: IPv4-mapped, IPv4-compatible (deprecated) and NAT64.
	 *
	 * @return string[] Twelve-byte binary prefixes.
	 */
	private static function embedded_ipv4_prefixes(): array {
		return array(
			str_repeat( "\0", 10 ) . "\xff\xff",
			str_repeat( "\0", 12 ),
			self::NAT64_WELL_KNOWN,
		);
	}

	/** An IPv4-mapped IPv6 address as the IPv4 address it is; anything else unchanged. */
	public static function unmap( string $ip ): string {
		$packed = false !== filter_var( $ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6 ) ? inet_pton( $ip ) : false;
		if ( false === $packed || substr( $packed, 0, 12 ) !== self::embedded_ipv4_prefixes()[0] ) {
			return $ip;
		}
		return (string) inet_ntop( substr( $packed, 12 ) );
	}

	/** Whether the first $bits bits of two binary strings are equal. */
	private static function same_prefix( string $a, string $b, int $bits ): bool {
		$whole = intdiv( $bits, 8 );
		$rest  = $bits % 8;
		// Binary-safe comparison: packed IPs contain null bytes, so strncmp()
		// (which stops at the first \0) would give false matches: use substr.
		if ( $whole > 0 && substr( $a, 0, $whole ) !== substr( $b, 0, $whole ) ) {
			return false;
		}
		if ( 0 === $rest ) {
			return true;
		}
		$mask = 0xff << ( 8 - $rest ) & 0xff;
		return ( ord( $a[ $whole ] ) & $mask ) === ( ord( $b[ $whole ] ) & $mask );
	}

	/**
	 * Split a range into its packed network and prefix length, or null when
	 * it is not one. The length must be written, in digits, and fit.
	 *
	 * @return array{0:string,1:int}|null
	 */
	private static function split_range( string $entry ): ?array {
		list( $net, $bits ) = array_pad( explode( '/', $entry, 2 ), 2, '' );
		$packed             = false !== filter_var( $net, FILTER_VALIDATE_IP ) ? inet_pton( $net ) : false;
		if ( false === $packed || '' === $bits || ! ctype_digit( $bits ) || (int) $bits > strlen( $packed ) * 8 ) {
			return null;
		}
		return array( $packed, (int) $bits );
	}

	/**
	 * Whether an IP matches one entry: an exact address or a CIDR range.
	 * Masks the packed byte representation, so IPv4 and IPv6 both work and
	 * an address never matches a range of the other family. An IPv4-mapped
	 * client or entry counts as IPv4. A malformed range matches nothing.
	 *
	 * @param string $ip    Client address.
	 * @param string $entry Address or range.
	 */
	public static function matches( string $ip, string $entry ): bool {
		$entry = trim( $entry );
		if ( '' === $entry ) {
			return false;
		}
		$ip        = self::unmap( $ip );
		$ip_packed = false !== filter_var( $ip, FILTER_VALIDATE_IP ) ? inet_pton( $ip ) : false;
		if ( false === $ip_packed ) {
			return false;
		}
		if ( false === strpos( $entry, '/' ) ) {
			$address = self::unmap( $entry );
			return false !== filter_var( $address, FILTER_VALIDATE_IP ) && $ip_packed === inet_pton( $address );
		}

		$range = self::split_range( $entry );
		if ( null === $range ) {
			return false;
		}
		list( $net, $bits ) = $range;
		if ( 16 === strlen( $net ) && $bits >= 96 && substr( $net, 0, 12 ) === self::embedded_ipv4_prefixes()[0] ) {
			$net   = substr( $net, 12 );
			$bits -= 96;
		}

		if ( strlen( $ip_packed ) !== strlen( $net ) ) {
			return false; // Another address family.
		}
		return self::same_prefix( $ip_packed, $net, $bits );
	}

	/**
	 * Validate one entry and give its normal form.
	 *
	 * An address is kept as typed (trimmed); an IPv4-mapped one becomes the
	 * IPv4 address. A range is written with its network address in canonical
	 * form; an IPv4-mapped range becomes the IPv4 range. A range wider than
	 * the given minimum prefix is refused ('too_wide'), the IPv4 minimum
	 * applying to the IPv4 addresses an IPv6 range embeds. Anything else that
	 * is not an address or a range is 'invalid'. The error message is the
	 * entry itself.
	 *
	 * @param string $entry  Address or range, as typed.
	 * @param int    $min_v4 Shortest IPv4 prefix accepted.
	 * @param int    $min_v6 Shortest IPv6 prefix accepted.
	 * @return string|\WP_Error
	 */
	public static function parse( string $entry, int $min_v4, int $min_v6 ) {
		$entry = trim( $entry );
		if ( false === strpos( $entry, '/' ) ) {
			return false !== filter_var( $entry, FILTER_VALIDATE_IP ) ? self::unmap( $entry ) : new \WP_Error( 'invalid', $entry );
		}
		$range = self::split_range( $entry );
		if ( null === $range ) {
			return new \WP_Error( 'invalid', $entry );
		}
		list( $packed, $bits ) = $range;
		if ( 4 === strlen( $packed ) ) {
			return $bits < $min_v4 ? new \WP_Error( 'too_wide', $entry ) : inet_ntop( $packed ) . '/' . $bits;
		}

		foreach ( self::embedded_ipv4_prefixes() as $index => $prefix ) {
			if ( $bits < 96 ) {
				// The range contains the whole embedded IPv4 space.
				if ( self::same_prefix( $packed, $prefix, $bits ) ) {
					return new \WP_Error( 'too_wide', $entry );
				}
				continue;
			}
			if ( substr( $packed, 0, 12 ) !== $prefix ) {
				continue;
			}
			if ( $bits - 96 < $min_v4 ) {
				return new \WP_Error( 'too_wide', $entry );
			}
			if ( 0 === $index ) {
				return inet_ntop( substr( $packed, 12 ) ) . '/' . ( $bits - 96 );
			}
			return inet_ntop( $packed ) . '/' . $bits;
		}

		if ( $bits < $min_v6 ) {
			return new \WP_Error( 'too_wide', $entry );
		}
		return inet_ntop( $packed ) . '/' . $bits;
	}
}
