# core-lib.pl
# Key storage and WebAuthn checks. Plain Perl without WebminCore, because it is
# also used by the page served before login and by the login check itself.

use strict;
use warnings;
use Digest::SHA qw(sha256 hmac_sha256);
use Fcntl qw(:DEFAULT :flock);
use MIME::Base64 ();

our ($pk_config_dir, $pk_var_dir);

# How long a challenge can be answered, in seconds
our $pk_challenge_ttl = 120;

# DER header of a P-256 public key, followed by the 64 byte curve point
my $spki_head = pack("H*", "3059301306072a8648ce3d020106082a8648ce3d03010703420004");

my @key_fields = ( 'login', 'user', 'id', 'spki', 'count', 'created', 'used', 'name' );

sub pk_b64enc { return MIME::Base64::encode_base64url($_[0]); }
sub pk_b64dec { return MIME::Base64::decode_base64url($_[0]); }

# pk_init(webmin-config-dir, webmin-var-dir)
sub pk_init
{
my ($config, $var) = @_;
$pk_config_dir = $config."/passkey";
$pk_var_dir = $var."/passkey";
}

# pk_read(file)
# Returns the contents, or undef if the file doesn't exist. Other errors die.
sub pk_read
{
my ($file) = @_;
open(my $fh, "<:raw", $file) or
	do { return undef if ($!{ENOENT}); die "Failed to read $file : $!\n"; };
local $/ = undef;
my $data = <$fh>;
close($fh);
return defined($data) ? $data : "";
}

# pk_write(file, data)
# Atomically replaces a file, readable by root only
sub pk_write
{
my ($file, $data) = @_;
my $tmp = "$file.$$.new";
unlink($tmp);
sysopen(my $fh, $tmp, O_WRONLY|O_CREAT|O_EXCL, 0600) or
	die "Failed to create $tmp : $!\n";
binmode($fh);
(print $fh $data) && close($fh) or
	do { my $err = $!; unlink($tmp); die "Failed to write $tmp : $err\n"; };
rename($tmp, $file) or die "Failed to replace $file : $!\n";
}

# pk_with_lock(&function)
# Runs a function while holding the only lock for keys and used challenges
sub pk_with_lock
{
my ($func) = @_;
sysopen(my $fh, "$pk_var_dir/lock", O_RDWR|O_CREAT, 0600) or
	die "Failed to open lock file : $!\n";
flock($fh, LOCK_EX) or die "Failed to lock : $!\n";
my $rv = $func->();
close($fh);
return $rv;
}

# pk_settings()
# Returns the relying party ID and the list of allowed origins
sub pk_settings
{
my %c;
foreach my $l (split(/\n/, pk_read("$pk_config_dir/config") // "")) {
	$c{$1} = $2 if ($l =~ /^(\w+)=(.*?)\s*$/);
	}
return ($c{'rpid'} // "", split(/\s+/, $c{'origins'} // ""));
}

# pk_list_keys()
# Returns all registered keys as hash refs
sub pk_list_keys
{
my @rv;
foreach my $l (split(/\n/, pk_read("$pk_config_dir/keys") // "")) {
	my %k;
	@k{@key_fields} = split(/\t/, $l, -1);
	push(@rv, \%k) if (defined($k{'name'}));
	}
return @rv;
}

# pk_save_keys(key, ...)
sub pk_save_keys
{
my (@keys) = @_;
my $data = "";
foreach my $k (@keys) {
	my @v = map { my $v = $k->{$_} // ""; $v =~ s/[\t\r\n]/ /g; $v }
		    @key_fields;
	$data .= join("\t", @v)."\n";
	}
pk_write("$pk_config_dir/keys", $data);
}

# pk_random(bytes)
sub pk_random
{
my ($len) = @_;
open(my $fh, "<:raw", "/dev/urandom") or die "No random source : $!\n";
my $got = read($fh, my $buf, $len);
close($fh);
defined($got) && $got == $len or die "Short read from random source\n";
return $buf;
}

# pk_secret([create])
sub pk_secret
{
my ($create) = @_;
my $s = pk_read("$pk_config_dir/secret");
if (!defined($s) && $create) {
	$s = pk_random(32);
	pk_write("$pk_config_dir/secret", $s);
	}
defined($s) && length($s) == 32 or die "Missing server secret\n";
return $s;
}

# pk_new_challenge(purpose)
# Returns time, random bytes and a signature over both plus the purpose.
# Nothing is stored, so unauthenticated requests can't use up any space.
sub pk_new_challenge
{
my ($purpose) = @_;
my $body = pack("N", time()).pk_random(16);
return $body.hmac_sha256("challenge\0$purpose\0$body", pk_secret());
}

# pk_check_challenge(challenge, purpose)
# Dies unless the challenge was issued here, for this purpose, recently
sub pk_check_challenge
{
my ($c, $purpose) = @_;
length($c) == 52 or die "Invalid challenge\n";
my $body = substr($c, 0, 20);
my $mac = hmac_sha256("challenge\0$purpose\0$body", pk_secret());
# Compare digests, so that timing reveals nothing about the expected value
sha256($mac) eq sha256(substr($c, 20)) or die "Invalid challenge\n";
my $age = time() - unpack("N", $body);
$age >= 0 && $age <= $pk_challenge_ttl or
	die "The request has expired, please try again\n";
}

# pk_use_challenge(challenge)
# Dies if the challenge was used before. Must be called with the lock held.
sub pk_use_challenge
{
my ($c) = @_;
my $id = unpack("H*", substr($c, 0, 20));
my $now = time();
my %used;
foreach my $l (split(/\n/, pk_read("$pk_var_dir/used") // "")) {
	my ($uid, $when) = split(/ /, $l);
	$used{$uid} = $when if ($when && $when > $now - 2*$pk_challenge_ttl);
	}
$used{$id} and die "This request was already used, please try again\n";
$used{$id} = $now;
pk_write("$pk_var_dir/used", join("", map { "$_ $used{$_}\n" } sort keys %used));
}

# pk_login_ids(login-name)
# Returns the key IDs to offer for a login name. Names without a key get a made
# up ID that never changes, so that the reply doesn't tell them apart.
sub pk_login_ids
{
my ($login) = @_;
$login = lc($login);
my @keys = pk_list_keys();
my @ids = map { $_->{'id'} } grep { lc($_->{'login'}) eq $login } @keys;
return @ids if (@ids);
my $len = @keys ? length(pk_b64dec($keys[0]->{'id'})) : 48;
my $fake = "";
for(my $i=0; length($fake) < $len; $i++) {
	$fake .= hmac_sha256("decoy\0$i\0$login", pk_secret());
	}
return (pk_b64enc(substr($fake, 0, $len)));
}

# pk_check_client_data(json, type, purpose)
# Validates what the browser signed, and returns the raw challenge
sub pk_check_client_data
{
my ($json, $type, $purpose) = @_;
require JSON::PP;
my $cd = eval { JSON::PP->new->utf8->decode($json) };
ref($cd) eq 'HASH' or die "Invalid browser data\n";
foreach my $f ('type', 'origin', 'challenge') {
	defined($cd->{$f}) && !ref($cd->{$f}) or die "Invalid browser data\n";
	}
$cd->{'type'} eq $type or die "Wrong request type\n";
my ($rpid, @origins) = pk_settings();
grep { $_ eq $cd->{'origin'} } @origins or
	die "This address is not allowed for passkeys\n";
$cd->{'crossOrigin'} and die "Requests from other sites are not allowed\n";
my $c = pk_b64dec($cd->{'challenge'});
pk_check_challenge($c, $purpose);
return $c;
}

# pk_check_auth_data(data)
# Validates site and touch, and returns the flags and signature counter
sub pk_check_auth_data
{
my ($ad) = @_;
length($ad) >= 37 or die "Invalid key data\n";
my ($rpid) = pk_settings();
$rpid ne "" && substr($ad, 0, 32) eq sha256($rpid) or
	die "The key was used for a different host\n";
my ($flags, $count) = unpack("CN", substr($ad, 32, 5));
$flags & 0x01 or die "The key was not touched\n";
return ($flags, $count);
}

# pk_check_signature(spki, signature, data)
# Verifies ECDSA with SHA-256 using the openssl command, without a shell
sub pk_check_signature
{
my ($spki, $sig, $data) = @_;
my $dir = "$pk_var_dir/check.$$.".unpack("H*", pk_random(8));
mkdir($dir, 0700) or die "Failed to create $dir : $!\n";
my %files = ( 'key' => $spki, 'sig' => $sig, 'data' => $data );
my $ok = eval {
	foreach my $f (keys %files) { pk_write("$dir/$f", $files{$f}); }
	local $SIG{'CHLD'} = 'DEFAULT';
	my $pid = fork();
	defined($pid) or die "Failed to fork : $!\n";
	if (!$pid) {
		open(STDIN, "<", "/dev/null");
		open(STDOUT, ">", "/dev/null");
		open(STDERR, ">", "/dev/null");
		{ no warnings 'exec';
		  exec("openssl", "dgst", "-sha256", "-keyform", "DER",
		       "-verify", "$dir/key", "-signature", "$dir/sig",
		       "$dir/data"); }
		require POSIX;
		POSIX::_exit(127);
		}
	waitpid($pid, 0) == $pid && $? == 0;
	};
unlink(map { "$dir/$_" } keys %files);
rmdir($dir);
$ok or die "The signature is not valid\n";
}

# pk_verify_login(webmin-user, token)
# Dies with a message unless the token is a valid, fresh answer from a key that
# belongs to the user
sub pk_verify_login
{
my ($user, $token) = @_;
length($token) < 8000 &&
  $token =~ /^wa1\.([\w\-]+)\.([\w\-]+)\.([\w\-]+)\.([\w\-]+)$/ or
	die "Invalid passkey response\n";
my ($id, $ad, $cd, $sig) = ($1, map { pk_b64dec($_) } ($2, $3, $4));
my $match = sub { $_[0]->{'id'} eq $id && $_[0]->{'user'} eq $user };
my ($key) = grep { $match->($_) } pk_list_keys();
$key or die "This key is not registered for this user\n";
my $challenge = pk_check_client_data($cd, "webauthn.get", "login");
my ($flags, $count) = pk_check_auth_data($ad);
pk_check_signature(pk_b64dec($key->{'spki'}), $sig, $ad.sha256($cd));
pk_with_lock(sub {
	# Read again, as the key may have been used or removed meanwhile
	my @keys = pk_list_keys();
	my ($key) = grep { $match->($_) } @keys;
	$key or die "This key is not registered for this user\n";
	pk_use_challenge($challenge);
	# Keys without a counter always send zero
	($count || $key->{'count'}) && $count <= $key->{'count'} and
		die "The key's signature counter did not increase\n";
	$key->{'count'} = $count;
	$key->{'used'} = time();
	pk_save_keys(@keys);
	});
}

# pk_register(login, webmin-user, name, auth-data, client-data)
# Validates a new key and stores it, or dies with a message
sub pk_register
{
my ($login, $user, $name, $ad, $cd) = @_;
my $challenge = pk_check_client_data($cd, "webauthn.create", "register\0$login");
my ($flags, $count) = pk_check_auth_data($ad);
$flags & 0x40 && length($ad) >= 55 or die "The key data is missing\n";
my $idlen = unpack("n", substr($ad, 53, 2));
$idlen >= 16 && $idlen <= 1023 && length($ad) >= 55 + $idlen + 77 or
	die "Invalid key data\n";
my $id = pk_b64enc(substr($ad, 55, $idlen));
# An ES256 key in CTAP2 canonical form always has this exact layout, so no
# general CBOR parser is needed
my $cose = substr($ad, 55 + $idlen, 77);
substr($cose, 0, 10) eq pack("H*", "a5010203262001215820") &&
  substr($cose, 42, 3) eq pack("H*", "225820") or
	die "This type of key is not supported\n";
my $spki = $spki_head.substr($cose, 10, 32).substr($cose, 45, 32);
pk_with_lock(sub {
	my @keys = pk_list_keys();
	grep { $_->{'id'} eq $id } @keys and
		die "This key is already registered\n";
	pk_use_challenge($challenge);
	push(@keys, { 'login' => $login, 'user' => $user, 'id' => $id,
		      'spki' => pk_b64enc($spki), 'count' => $count,
		      'created' => time(), 'used' => '', 'name' => $name });
	pk_save_keys(@keys);
	});
return $id;
}

1;
