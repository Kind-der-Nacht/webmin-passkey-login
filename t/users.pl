# Creates throwaway test users. The passwords and the TOTP secret are examples.
$ENV{WEBMIN_CONFIG}="/etc/webmin"; $ENV{WEBMIN_VAR}="/var/webmin"; $main::no_acl_check=1;
chdir "/usr/share/webmin/acl"; $0="/usr/share/webmin/acl/x.pl"; require './acl-lib.pl';
&get_miniserv_config(\%m); $m{twofactor_provider}='totp'; $m{unixauth}='bob=root'; &put_miniserv_config(\%m);
foreach my $n ("root","anna") {
	my ($u)=grep {$_->{name} eq $n} &list_users();
	if (!$u) { &create_user({name=>$n,pass=>&encrypt_password("Anna-pw-123"),modules=>["acl"]}); ($u)=grep {$_->{name} eq $n} &list_users(); }
	$u->{twofactor_provider}='totp'; $u->{twofactor_id}='JBSWY3DPEHPK3PXP'; &modify_user($n,$u);
	}
