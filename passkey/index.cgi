#!/usr/bin/perl
# Show registered keys and the login settings

use strict;
use warnings;
no warnings 'uninitialized';
require './passkey-lib.pl';
our (%text, %in, %config, %access, $remote_user, $module_name);

&ui_print_header(undef, $text{'index_title'}, "", undef, undef, 1);

my %miniserv;
&get_miniserv_config(\%miniserv);
my $enabled = &is_enabled(\%miniserv);
my $two = &has_twofactor(&webmin_user());

# Explain what is still missing
if (!$miniserv{'twofactor_provider'} || !$two) {
	print &ui_alert_box(&text('index_notwo', $miniserv{'twofactor_provider'} ?
		"../acl/twofactor_form.cgi" : "../webmin/edit_twofactor.cgi"),
		'warn');
	}
if (!$enabled) {
	print &ui_alert_box($access{'manage'} ? $text{'index_off'} :
			    $text{'index_offuser'}, 'info');
	}
elsif (&current_host() ne $config{'rpid'}) {
	print &ui_alert_box(&text('index_otherhost',
		"<tt>".&html_escape($config{'rpid'})."</tt>"), 'warn');
	}

# Keys of this user, and of everyone else for administrators
my @keys = grep { &can_edit_key($_) } &pk_list_keys();
print &ui_subheading($text{'index_keys'});
if (@keys) {
	print &ui_form_start("save_keys.cgi", "post");
	print &ui_columns_start([ "", $text{'index_name'},
		$access{'manage'} ? ( $text{'index_user'} ) : ( ),
		$text{'index_created'}, $text{'index_used'} ], 100);
	foreach my $k (sort { $a->{'login'} cmp $b->{'login'} ||
			      $a->{'created'} <=> $b->{'created'} } @keys) {
		print &ui_columns_row([
			&ui_checkbox("d", $k->{'id'}, "", 0),
			&ui_textbox("name_".$k->{'id'}, $k->{'name'}, 30, 0, 60),
			$access{'manage'} ? ( &html_escape($k->{'login'}) ) : ( ),
			&make_date($k->{'created'}),
			$k->{'used'} ? &make_date($k->{'used'}) :
				       $text{'index_never'} ]);
		}
	print &ui_columns_end();
	print &ui_form_end([ [ "save", $text{'index_save'} ],
			     [ "delete", $text{'index_delete'} ] ]);
	}
else {
	print &ui_tag('p', $text{'index_none'});
	}
if ($config{'rpid'}) {
	print &ui_form_start("add_form.cgi");
	print &ui_form_end([ [ undef, $text{'index_add'} ] ]);
	}

# Settings
if ($access{'manage'}) {
	print &ui_hr();
	print &ui_form_start("save_settings.cgi", "post");
	print &ui_table_start($text{'index_settings'}, undef, 2);
	print &ui_table_row($text{'index_status'},
		$enabled ? $text{'index_on'} : $text{'index_disabled'});
	print &ui_table_row($text{'index_rpid'},
		&ui_textbox("rpid", $config{'rpid'}, 40)."<br>".
		$text{'index_rpiddesc'});
	print &ui_table_row($text{'index_origins'},
		&ui_textbox("origins", $config{'origins'}, 60)."<br>".
		$text{'index_originsdesc'});
	print &ui_table_end();
	print &ui_form_end([
		[ "save", $text{'index_savesettings'} ],
		$enabled ? [ "disable", $text{'index_disable'} ]
			 : [ "enable", $text{'index_enable'} ] ]);
	}

&ui_print_footer("/", $text{'index'});
