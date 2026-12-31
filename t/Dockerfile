# Test system only. Debian 13 with Webmin, and the Perl modules it needs.
FROM buildpack-deps:trixie
ARG WEBMIN=2.691
# Optional newer version, only downloaded, to test upgrades
ARG NEXT=
RUN set -e; for m in C/CH/CHRISN/Net-SSLeay-1.94 T/TO/TODDR/IO-Tty-1.31; do \
  mkdir /b; curl -sfL https://www.cpan.org/authors/id/$m.tar.gz | tar xz -C /b; cd /b/*; \
  perl Makefile.PL </dev/null >/dev/null; make -j4 >/dev/null 2>&1; make install >/dev/null; cd /; rm -rf /b; done
RUN curl -sfL -o /tmp/webmin.deb https://github.com/webmin/webmin/releases/download/$WEBMIN/webmin_${WEBMIN}_all.deb \
  && dpkg -i --force-depends /tmp/webmin.deb
RUN [ -z "$NEXT" ] || curl -sfL -o /root/next.deb https://github.com/webmin/webmin/releases/download/$NEXT/webmin_${NEXT}_all.deb
COPY users.pl /root/
