# passkey-lib.pl
# Functions for the module's own pages and for changing Webmin's settings

BEGIN { push(@INC, ".."); };
use strict;
use warnings;
no warnings 'redefine';
no warnings 'uninitialized';
use WebminCore;
&init_config();
our (%text, %in, %config, %gconfig, $config_directory, $var_directory,
     $root_directory, $module_name, $module_config_directory,
     $module_root_directory, $remote_user, $base_remote_user, %access);
require "$module_root_directory/core-lib.pl";
our ($pk_var_dir);
%access = &get_module_acl();
$access{'manage'} = &is_full_admin() if ($access{'manage'} == 2);
&pk_init($config_directory, $var_directory);
&setup_directories();

our $wrapper_file = "$module_config_directory/twofactor.pl";

# setup_directories()
# Makes sure only root can read the module's files, and creates the secret
sub setup_directories
{
foreach my $d ($module_config_directory, $pk_var_dir) {
	mkdir($d, 0700) if (!-d $d);
	chmod(0700, $d);
	}
&pk_with_lock(sub { &pk_secret(1) });
}

# is_full_admin()
# Returns 1 if this user can change the permissions of all Webmin users. Such
# users could give themselves the right to manage passkeys anyway.
sub is_full_admin
{
return 0 if (!&foreign_available("acl"));
my %acl = &get_module_acl(undef, "acl");
return $acl{'users'} eq '*' && $acl{'mode'} == 0 && $acl{'acl'} ? 1 : 0;
}

# is_enabled([&miniserv])
sub is_enabled
{
my ($miniserv) = @_;
if (!$miniserv) {
	$miniserv = { };
	&get_miniserv_config($miniserv);
	}
return $miniserv->{'twofactor_wrapper'} eq $wrapper_file;
}

# default_unauthcgi()
# Returns this Webmin version's list of pages available without login
sub default_unauthcgi
{
my $src = &read_file_contents("$root_directory/miniserv-lib.pl") || "";
if ($src =~ /"unauthcgi",\s*"([^"]+)"/) {
	my $rv = $1;
	$rv =~ s/\\(.)/$1/g;
	return $rv;
	}
return '^/forgot_form.cgi$ ^/forgot_send.cgi$ ^/forgot.cgi$';
}

# our_unauthcgi()
sub our_unauthcgi
{
return ( "^/$module_name/challenge\\.cgi\$", "^/$module_name/login\\.js\$" );
}

# login_tag()
# Returns the HTML that loads our script on the login page. Must not contain
# the text "href", as the theme would turn that into a link.
sub login_tag
{
my %minfo = &get_module_info($module_name);
return "<script src=\"".&get_webprefix()."/$module_name/login.js?".
       $minfo{'version'}."\"".
       join("", map { " data-$_=\"".&html_escape($text{'login_'.$_})."\"" }
		    ( "button", "touch", "failed" )).
       " data-origins=\"".&html_escape($config{'origins'})."\" defer></script>";
}

# remove_login_tag(string)
sub remove_login_tag
{
my ($str) = @_;
$str =~ s/<script src="[^"]*\/\Q$module_name\E\/login\.js[^"]*"[^>]*><\/script>//g;
return $str;
}

# login_text_files()
# Returns the custom text files that can set the text below the login form. The
# language specific ones override the global one, but only matter if they do.
sub login_text_files
{
my @rv = ( "$config_directory/custom-lang" );
foreach my $f (glob("$config_directory/custom-lang.*")) {
	my %lang;
	next if ($f !~ /custom-lang\.[A-Za-z_]+$/);
	&read_file($f, \%lang);
	push(@rv, $f) if (defined($lang{'session_postfix'}));
	}
return @rv;
}

# save_login_tag(file, ...)
# Adds our script to the login page, or updates it
sub save_login_tag
{
foreach my $f (@_) {
	my %lang;
	&lock_file($f);
	&read_file($f, \%lang);
	$lang{'session_postfix'} =
		&remove_login_tag($lang{'session_postfix'}).&login_tag();
	&write_file($f, \%lang);
	&unlock_file($f);
	}
}

# enable_passkeys()
# Hooks into the login. Returns undef on success or an error message.
sub enable_passkeys
{
my $conf = &get_miniserv_config_file();
my @files = &login_text_files();
foreach my $f (@files) {
	my %lang;
	&read_file($f, \%lang);
	return &text('enable_ehref', "<tt>$f</tt>")
		if ($lang{'session_postfix'} =~ /href/);
	}
&lock_file($conf);
my %miniserv;
&get_miniserv_config(\%miniserv);
my $old = $miniserv{'twofactor_wrapper'};
if ($old && $old ne $wrapper_file && $old ne "$root_directory/acl/twofactor.pl") {
	&unlock_file($conf);
	return &text('enable_ewrapper', "<tt>".&html_escape($old)."</tt>");
	}

# Create the wrapper before anything refers to it
my $src = &read_file_contents("$module_root_directory/wrapper-template.pl");
my $perl = &get_perl_path();
$src =~ s/__ROOT__/$root_directory/g;
$src =~ s/__MODULE__/$module_root_directory/g;
$src =~ s/__PERL__/$perl/g;
&pk_write($wrapper_file, $src);
chmod(0700, $wrapper_file);

# Show our script on the login page
&save_login_tag(@files);

# Allow access to it, keeping the existing pages
$config{'default_unauthcgi'} = &is_default_unauthcgi(\%miniserv)
	if ($old ne $wrapper_file);
&save_module_config();
&set_unauthcgi(\%miniserv, 1);
$miniserv{'twofactor_wrapper'} = $wrapper_file;
&put_miniserv_config(\%miniserv);
&unlock_file($conf);
return undef;
}

# other_unauthcgi(&miniserv)
# Returns the configured pages available without login, except for ours
sub other_unauthcgi
{
my ($miniserv) = @_;
my %ours = map { $_, 1 } &our_unauthcgi();
return grep { !$ours{$_} } split(/\s+/, $miniserv->{'unauthcgi'});
}

# is_default_unauthcgi(&miniserv)
# Returns 1 if Webmin's own list is used, ignoring our pages. They can be left
# over if only twofactor_wrapper was removed by hand.
sub is_default_unauthcgi
{
my ($miniserv) = @_;
my $list = join(" ", &other_unauthcgi($miniserv));
return $list eq '' || $list eq &default_unauthcgi() ? 1 : 0;
}

# set_unauthcgi(&miniserv, enable)
# Adds or removes our pages from those available without login
sub set_unauthcgi
{
my ($miniserv, $enable) = @_;
my $default = $config{'default_unauthcgi'} || &is_default_unauthcgi($miniserv);
my @list = $default ? split(/\s+/, &default_unauthcgi())
		    : &other_unauthcgi($miniserv);
if ($enable) {
	$miniserv->{'unauthcgi'} = join(" ", @list, &our_unauthcgi());
	}
elsif ($default) {
	delete($miniserv->{'unauthcgi'});
	}
else {
	$miniserv->{'unauthcgi'} = join(" ", @list);
	}
}

# disable_passkeys()
# Undoes all changes made by enable_passkeys. Registered keys are kept.
sub disable_passkeys
{
my $conf = &get_miniserv_config_file();
&lock_file($conf);
my %miniserv;
&get_miniserv_config(\%miniserv);
delete($miniserv{'twofactor_wrapper'}) if (&is_enabled(\%miniserv));
&set_unauthcgi(\%miniserv, 0);
&put_miniserv_config(\%miniserv);
&unlock_file($conf);
foreach my $f (&login_text_files()) {
	next if (!-r $f);
	my %lang;
	&lock_file($f);
	&read_file($f, \%lang);
	$lang{'session_postfix'} = &remove_login_tag($lang{'session_postfix'});
	delete($lang{'session_postfix'}) if ($lang{'session_postfix'} !~ /\S/);
	if (%lang) {
		&write_file($f, \%lang);
		}
	else {
		&unlink_file($f);
		}
	&unlock_file($f);
	}
}

# parse_host_settings(host, origins)
# Returns the validated settings, or calls error
sub parse_host_settings
{
my ($rpid, $origins) = @_;
$rpid = lc($rpid);
$rpid =~ s/^\s+|\s+$//g;
$rpid =~ /^[a-z0-9]([a-z0-9.\-]*[a-z0-9])?$/ && $rpid =~ /[a-z]/ ||
	&error($text{'save_erpid'});
my @origins = split(/\s+/, lc($origins));
@origins = grep { $_ ne '' } @origins;
@origins || &error($text{'save_eorigins'});
foreach my $o (@origins) {
	$o =~ s/\/$//;
	$o =~ s/:443$//;
	$o =~ /^https:\/\/([a-z0-9.\-]+)(:\d+)?$/ &&
	  $1 eq $rpid ||
		&error(&text('save_eorigin', &html_escape($o)));
	}
return ($rpid, join(" ", @origins));
}

# current_host()
# Returns the hostname of this request. Only for a hint on the module's page,
# as it can differ from the browser's address behind a proxy.
sub current_host
{
my $host = lc($ENV{'HTTP_HOST'});
$host =~ s/:\d+$//;
return $host;
}

# has_twofactor(webmin-user)
# Returns 1 if Webmin asks this user for a second factor
sub has_twofactor
{
my ($user) = @_;
&foreign_require("acl");
my ($u) = grep { $_->{'name'} eq $user } &acl::list_users();
return $u && $u->{'twofactor_provider'} ? 1 : 0;
}

# webmin_user()
# The Webmin user whose permissions the current login name has
sub webmin_user
{
return $base_remote_user || $remote_user;
}

# clean_key_name(name)
sub clean_key_name
{
my ($name) = @_;
$name =~ s/[\x00-\x1f\x7f]/ /g;
$name =~ s/^\s+|\s+$//g;
return $name eq '' ? $text{'add_defname'} : substr($name, 0, 60);
}

# can_edit_key(&key)
sub can_edit_key
{
my ($k) = @_;
return $access{'manage'} || $k->{'login'} eq $remote_user;
}

1;
