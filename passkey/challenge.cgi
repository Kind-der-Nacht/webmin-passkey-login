#!/usr/bin/perl
# Served before login. Returns a signed challenge and the key IDs for a login
# name. Doesn't write anything or run any commands.

use strict;
use warnings;
my ($dir) = $0 =~ /^(.*)\/[^\/]+$/;
require(($dir || ".")."/core-lib.pl");
our ($pk_config_dir);

my $reply = eval {
	pk_init($ENV{'WEBMIN_CONFIG'} || "/etc/webmin",
		$ENV{'WEBMIN_VAR'} || "/var/webmin");
	($ENV{'REQUEST_METHOD'} || "") eq "POST" or die "POST only\n";
	my $len = $ENV{'CONTENT_LENGTH'} || 0;
	$len =~ /^\d+$/ && $len > 0 && $len <= 1000 or die "Bad length\n";
	read(STDIN, my $body, $len) == $len or die "Short request\n";
	my ($user) = $body =~ /^user=([A-Za-z0-9_.~%+*\@!'()\-]*)$/
		or die "Bad request\n";
	$user =~ s/\+/ /g;
	$user =~ s/%([0-9A-Fa-f]{2})/chr(hex($1))/ge;
	$user =~ s/^\s+|\s+$//g;
	my ($rpid) = pk_settings();
	$rpid =~ /^[a-z0-9.\-]+$/ or die "Not set up\n";
	'{"challenge":"'.pk_b64enc(pk_new_challenge("login")).'",'.
	'"rpId":"'.$rpid.'",'.
	'"ids":['.join(",", map { "\"$_\"" } pk_login_ids($user)).']}';
	};
print "Content-type: application/json\n";
print "Cache-Control: no-store\n";
print "X-Content-Type-Options: nosniff\n\n";
print $reply || '{"error":1}', "\n";
