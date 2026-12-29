# acl_security.pl

use strict;
use warnings;
no warnings 'uninitialized';
require 'passkey-lib.pl';
our (%text, %in);

# acl_security_form(&options)
sub acl_security_form
{
my ($o) = @_;
print &ui_table_row($text{'acl_manage'},
	&ui_radio("manage", $o->{'manage'},
		  [ [ 2, $text{'acl_manage2'} ],
		    [ 1, $text{'yes'} ],
		    [ 0, $text{'no'} ] ]), 3);
}

# acl_security_save(&options)
sub acl_security_save
{
my ($o) = @_;
$o->{'manage'} = $in{'manage'} =~ /^[012]$/ ? $in{'manage'} : 0;
}

1;
