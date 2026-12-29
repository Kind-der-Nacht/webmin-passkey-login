# uninstall.pl
# Called when the module or Webmin itself is removed

use strict;
use warnings;
no warnings 'uninitialized';
require 'passkey-lib.pl';

sub module_uninstall
{
if (&is_enabled()) {
	&disable_passkeys();
	&restart_miniserv(1);
	}
}

1;
