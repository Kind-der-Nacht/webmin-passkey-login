#!/usr/bin/perl
# Save the hostname, or turn passkeys at login on or off

use strict;
use warnings;
no warnings 'uninitialized';
require './passkey-lib.pl';
our (%text, %in, %config, %access);
&error_setup($text{'save_err'});
&ReadParse();
$access{'manage'} || &error($text{'eaccess'});

if ($in{'disable'}) {
	&disable_passkeys();
	&webmin_log("disable");
	&restart_miniserv();
	&redirect("");
	exit;
	}

my ($rpid, $origins) = &parse_host_settings($in{'rpid'}, $in{'origins'});
if ($rpid ne $config{'rpid'} && $config{'rpid'} && &pk_list_keys() &&
    !$in{'confirm'}) {
	# Existing keys only work for the old hostname
	&ui_print_header(undef, $text{'save_title'}, "");
	print &ui_confirmation_form("save_settings.cgi",
		&text('save_confirm', "<tt>".&html_escape($config{'rpid'})."</tt>",
		      "<tt>".&html_escape($rpid)."</tt>"),
		[ [ "rpid", $rpid ], [ "origins", $origins ],
		  [ $in{'enable'} ? "enable" : "save", 1 ] ],
		[ [ "confirm", $text{'save_ok'} ] ]);
	&ui_print_footer("", $text{'index_return'});
	exit;
	}
if ($in{'enable'}) {
	my %miniserv;
	&get_miniserv_config(\%miniserv);
	$miniserv{'twofactor_provider'} || &error($text{'enable_etwo'});
	$miniserv{'ssl'} || $ENV{'HTTPS'} eq 'ON' || &error($text{'enable_essl'});
	&has_command("openssl") || &error($text{'enable_eopenssl'});
	}
$config{'rpid'} = $rpid;
$config{'origins'} = $origins;
&save_module_config();
if ($in{'enable'}) {
	my $err = &enable_passkeys();
	&error($err) if ($err);
	&webmin_log("enable", undef, undef, { 'rpid' => $rpid });
	&restart_miniserv();
	}
else {
	&save_login_tag(&login_text_files()) if (&is_enabled());
	&webmin_log("settings", undef, undef, { 'rpid' => $rpid });
	}
&redirect("");
