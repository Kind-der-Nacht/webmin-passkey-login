#!/usr/bin/perl
# Store a new key

use strict;
use warnings;
no warnings 'uninitialized';
require './passkey-lib.pl';
our (%text, %in, %config, $remote_user);
&error_setup($text{'add_err'});
&ReadParse();
$in{'ad'} =~ /^[\w\-]+$/ && $in{'cd'} =~ /^[\w\-]+$/ ||
	&error($text{'add_enodata'});
my $name = &clean_key_name($in{'name'});
eval {
	&pk_register($remote_user, &webmin_user(), $name,
		     &pk_b64dec($in{'ad'}), &pk_b64dec($in{'cd'}));
	} || &error(&html_escape($@));
&webmin_log("add", "key", $name, { 'login' => $remote_user });
&redirect("");
