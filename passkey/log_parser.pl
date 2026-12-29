# log_parser.pl

use strict;
use warnings;
no warnings 'uninitialized';
require 'passkey-lib.pl';
our (%text);

# parse_webmin_log(user, script, action, type, object, &params)
sub parse_webmin_log
{
my ($user, $script, $action, $type, $object, $p) = @_;
return &text("log_$action", "<i>".&html_escape($object || $p->{'rpid'})."</i>",
	     "<tt>".&html_escape($p->{'login'})."</tt>");
}

1;
