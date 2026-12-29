#!/usr/bin/perl
# Rename or delete registered keys

use strict;
use warnings;
no warnings 'uninitialized';
require './passkey-lib.pl';
our (%text, %in, %config, %access);
&error_setup($in{'delete'} ? $text{'delete_err'} : $text{'rename_err'});
&ReadParse();

if ($in{'delete'}) {
	my %d = map { $_, 1 } split(/\0/, $in{'d'});
	my @sel = grep { $d{$_->{'id'}} && &can_edit_key($_) } &pk_list_keys();
	@sel || &error($text{'delete_enone'});
	if (!$in{'confirm'}) {
		&ui_print_header(undef, $text{'delete_title'}, "");
		print &ui_confirmation_form("save_keys.cgi",
			&text('delete_rusure', join(", ",
				map { "<b>".&html_escape($_->{'name'})."</b>" }
				    @sel)),
			[ [ "delete", 1 ], map { [ "d", $_->{'id'} ] } @sel ],
			[ [ "confirm", $text{'index_delete'} ] ]);
		&ui_print_footer("", $text{'index_return'});
		exit;
		}
	eval {
		&pk_with_lock(sub {
			&pk_save_keys(grep { !($d{$_->{'id'}} &&
					       &can_edit_key($_)) }
					   &pk_list_keys());
			});
		1;
		} || &error(&html_escape($@));
	foreach my $k (@sel) {
		&webmin_log("delete", "key", $k->{'name'},
			    { 'login' => $k->{'login'} });
		}
	}
else {
	my @renamed;
	eval {
		&pk_with_lock(sub {
			my @keys = &pk_list_keys();
			foreach my $k (@keys) {
				my $n = $in{"name_".$k->{'id'}};
				next if (!defined($n) || !&can_edit_key($k));
				$n = &clean_key_name($n);
				next if ($n eq $k->{'name'});
				$k->{'name'} = $n;
				push(@renamed, $k);
				}
			&pk_save_keys(@keys) if (@renamed);
			});
		1;
		} || &error(&html_escape($@));
	foreach my $k (@renamed) {
		&webmin_log("rename", "key", $k->{'name'},
			    { 'login' => $k->{'login'} });
		}
	}
&redirect("");
