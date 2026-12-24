<?php
/**
 * Onboarding wizard: the screen that decides how a site starts, and the one
 * that says what actually happened.
 *
 * Reached by the one-shot redirect after a fresh activation, and again at any
 * time from "Review the setup assistant" on the Settings tab. Because it is
 * revisitable, it cannot be written as a first run: until 2.7.1 it showed the
 * same two cards to an untouched site and to a fully configured one, so the
 * only way to know whether the recommended protections were on was to go and
 * look at every one of them. It now reads the real state on every render
 * (SafeBaseline::preview(), which writes nothing) and prints it line by line.
 *
 * Applying no longer redirects on trust either. SafeBaseline::apply() has
 * always returned what it switched on and the browser has always thrown that
 * away; the report now lands on this very screen, each line linking to the
 * setting it names, before the administrator moves on.
 *
 * The wizard has its own script, independent of the settings bundle.
 *
 * @package LoginArmor
 *
 * @var bool   $first_run   True only the first time the wizard is displayed.
 */

// phpcs:disable WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedVariableFound
//
// Same line as every other view in admin/views/. These files are included from
// inside a method, so their variables are locals, but a sniff reading one file
// on its own cannot see that and reports them as unprefixed globals. 2.7.1
// rewrote this view and the line was lost with the old body, which put twelve
// warnings back into a build whose baseline is empty.

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

$la_ob_ready    = class_exists( '\LoginArmor\Setup\SafeBaseline' );
$la_ob_items    = $la_ob_ready ? \LoginArmor\Setup\SafeBaseline::preview() : array();
$la_ob_manual   = $la_ob_ready ? \LoginArmor\Setup\SafeBaseline::deliberate_modules() : array();
$la_ob_settings = admin_url( 'admin.php?page=login-armor&tab=settings' );
$la_ob_first    = ! isset( $first_run ) || (bool) $first_run;

// How many lines the Simple setup would still change. Zero is a state of its
// own: offering a button that would do nothing, under a badge reading
// RECOMMENDED, is the exact "I cannot tell whether it is on" this screen was
// reported for.
$la_ob_todo = 0;
foreach ( $la_ob_items as $la_ob_item ) {
	if ( 'on' !== $la_ob_item['state'] ) {
		++$la_ob_todo;
	}
}

/**
 * The words attached to a state, before anything is applied.
 *
 * @param string $state on|partial|off.
 * @return array{0:string,1:string} [ chip text, chip variant ].
 */
$la_ob_chip = static function ( string $state ): array {
	if ( 'on' === $state ) {
		return array( __( 'Already on', 'login-armor' ), 'on' );
	}
	if ( 'partial' === $state ) {
		return array( __( 'Will be completed', 'login-armor' ), 'partial' );
	}
	return array( __( 'Will be turned on', 'login-armor' ), 'todo' );
};
?>
<div id="la-root" class="la-root la-onboarding-root">
	<main class="la-content la-onboarding">
	<div class="la-onboarding__head">
		<h1>
			<?php
			echo esc_html(
				$la_ob_first
					? __( 'Welcome to Login Armor', 'login-armor' )
					: __( 'Where this site stands', 'login-armor' )
			);
			?>
		</h1>
		<p>
			<?php
			echo esc_html(
				$la_ob_first
					? __( 'Choose how you want to start. You can change every setting afterwards, nothing here is permanent.', 'login-armor' )
					: __( 'Every line below is read from this site as it is right now. Nothing on this page changes anything until you ask for it.', 'login-armor' )
			);
			?>
		</p>
	</div>

	<div class="la-onboarding__cards" data-la-onboard-cards>
		<div class="la-onboarding__card la-onboarding__card--reco">
			<h2>
				<?php esc_html_e( 'Simple setup', 'login-armor' ); ?>
				<?php if ( $la_ob_todo > 0 ) : ?>
					<span class="la-onboarding__rec"><?php esc_html_e( 'RECOMMENDED', 'login-armor' ); ?></span>
				<?php else : ?>
					<span class="la-onboarding__rec la-onboarding__rec--done"><?php esc_html_e( 'ALREADY IN PLACE', 'login-armor' ); ?></span>
				<?php endif; ?>
			</h2>
			<p>
				<?php
				echo esc_html(
					$la_ob_todo > 0
						? __( 'The safe essentials: they protect your site with no risk of locking you out or breaking your theme. Here is what is already on, and what this would add.', 'login-armor' )
						: __( 'The safe essentials: they protect your site with no risk of locking you out or breaking your theme.', 'login-armor' )
				);
				?>
			</p>

			<?php if ( empty( $la_ob_items ) ) : ?>
				<p class="la-onboarding__error"><?php esc_html_e( 'The safe baseline could not be read on this install, so this screen cannot say what is on. Open the Settings tab: each module states its own state there.', 'login-armor' ); ?></p>
			<?php else : ?>
				<ul class="la-onboarding__list">
					<?php
					foreach ( $la_ob_items as $la_ob_item ) :
						list( $la_ob_text, $la_ob_variant ) = $la_ob_chip( (string) $la_ob_item['state'] );
						?>
						<li class="la-onboarding__row">
							<a href="<?php echo esc_url( $la_ob_settings . '#' . $la_ob_item['section'] ); ?>"><?php echo esc_html( (string) $la_ob_item['label'] ); ?></a>
							<?php if ( '' !== (string) $la_ob_item['detail'] ) : ?>
								<span class="la-onboarding__detail"><?php echo esc_html( (string) $la_ob_item['detail'] ); ?></span>
							<?php endif; ?>
							<span class="la-onboarding__chip la-onboarding__chip--<?php echo esc_attr( $la_ob_variant ); ?>"><?php echo esc_html( $la_ob_text ); ?></span>
						</li>
					<?php endforeach; ?>
				</ul>
			<?php endif; ?>

			<p class="la-onboarding__note">
				<?php esc_html_e( 'The request firewall and the bot challenge start in monitor mode: they watch and record, they block nothing. After a week of monitoring, Login Armor tells you whether they can safely start blocking.', 'login-armor' ); ?>
			</p>

			<?php if ( $la_ob_todo > 0 ) : ?>
				<button type="button" class="la-onboarding__btn la-onboarding__btn--primary" data-la-onboard="simple">
					<?php
					echo esc_html(
						sprintf(
							/* translators: %d: number of protections the simple setup would turn on. */
							_n( 'Turn on the %d missing protection', 'Turn on the %d missing protections', $la_ob_todo, 'login-armor' ),
							$la_ob_todo
						)
					);
					?>
				</button>
			<?php elseif ( ! empty( $la_ob_items ) ) : ?>
				<p class="la-onboarding__done"><?php esc_html_e( 'Everything the Simple setup turns on is already on. There is nothing to apply.', 'login-armor' ); ?></p>
			<?php endif; ?>
		</div>

		<div class="la-onboarding__card la-onboarding__card--aside">
			<h2><?php esc_html_e( 'What only you can decide', 'login-armor' ); ?></h2>
			<p><?php esc_html_e( 'The Simple setup never touches these five: each one can lock someone out or change what your visitors see, so none of them is switched on for you. Their state on this site:', 'login-armor' ); ?></p>
			<ul class="la-onboarding__list">
				<?php foreach ( $la_ob_manual as $la_ob_module ) : ?>
					<li class="la-onboarding__row">
						<a href="<?php echo esc_url( $la_ob_settings . '#' . $la_ob_module['section'] ); ?>"><?php echo esc_html( (string) $la_ob_module['label'] ); ?></a>
						<span class="la-onboarding__chip la-onboarding__chip--<?php echo 'on' === $la_ob_module['state'] ? 'on' : 'off'; ?>">
							<?php echo esc_html( 'on' === $la_ob_module['state'] ? __( 'Active', 'login-armor' ) : __( 'Disabled', 'login-armor' ) ); ?>
						</span>
					</li>
				<?php endforeach; ?>
			</ul>
			<p class="la-onboarding__note"><?php esc_html_e( 'Each name above opens its own settings, where the module explains what it changes before you switch it on.', 'login-armor' ); ?></p>
		</div>
	</div>

	<div class="la-onboarding__report" data-la-onboard-report hidden tabindex="-1"></div>

	<p class="la-onboarding__skip">
		<a href="<?php echo esc_url( $la_ob_settings ); ?>"><?php esc_html_e( 'Go to the settings and configure it myself', 'login-armor' ); ?></a>
	</p>
	</main>
</div>
