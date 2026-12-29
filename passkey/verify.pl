#!/usr/bin/perl
# Checks a passkey response at login. Called by the wrapper script with the
# parameters user provider id token api-key. Exits with 0 only on success.

use strict;
use warnings;
my ($dir) = $0 =~ /^(.*)\/[^\/]+$/;
my $ok = eval {
	require(($dir || ".")."/core-lib.pl");
	@ARGV == 5 or die "Usage: $0 user provider id token api-key\n";
	pk_init($ENV{'WEBMIN_CONFIG'} || "/etc/webmin",
		$ENV{'WEBMIN_VAR'} || "/var/webmin");
	pk_verify_login($ARGV[0], $ARGV[3]);
	1;
	};
if (!$ok) {
	my $err = $@ || "Passkey check failed";
	$err =~ s/\s+/ /g;
	print $err, "\n";
	exit(1);
	}
exit(0);
