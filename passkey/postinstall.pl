# postinstall.pl
# Called after the module or Webmin itself is installed or upgraded

use strict;
use warnings;
no warnings 'uninitialized';
require 'passkey-lib.pl';

sub module_install
{
# Refresh the wrapper, and pick up new default pages from a new Webmin version
if (&is_enabled()) {
	my %before = &miniserv_settings();
	&enable_passkeys();
	my %after = &miniserv_settings();
	&restart_miniserv(1)
		if ($before{'unauthcgi'} ne $after{'unauthcgi'});
	}
}

sub miniserv_settings
{
my %miniserv;
&get_miniserv_config(\%miniserv);
return %miniserv;
}

1;
