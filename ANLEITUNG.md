# Anleitung

Inoffizielles Modul, nicht vom Webmin-Projekt und mit KI (Claude) entwickelt. Näheres in der [README](README.md).

Auf jedem Server einzeln ausführen. Voraussetzungen: Webmin läuft mit gültigem Zertifikat unter einem festen Hostnamen, und für den Benutzer sind Einmalcodes (TOTP) bereits eingerichtet.

## Vorher

SSH-Sitzung als root öffnen und bis zum Ende offen lassen. Einstellungen sichern:

    cp -a /etc/webmin/miniserv.conf /root/miniserv.conf.vor-passkey

Falls diese Datei vorhanden ist, auch sie sichern:

    cp -a /etc/webmin/custom-lang /root/custom-lang.vor-passkey

## Installieren

1. In Webmin **Webmin-Konfiguration → Webmin-Module** öffnen und `passkey-0.1.3.wbm.gz` als hochgeladene Datei installieren. Am Login ändert sich dadurch noch nichts.
2. **Webmin → Passkey-Anmeldung** öffnen. **Hostname** (ohne https und Port) und **Webmin-Adressen** (mit https und Port) genau so eintragen, wie sie der Browser zeigt, und auf **Bei der Anmeldung einschalten** klicken. Webmin startet dabei neu.
3. **Schlüssel hinzufügen** wählen, einen Namen vergeben und den Sicherheitsschlüssel berühren.
4. In einem privaten Browserfenster anmelden. Dort zuerst auf **Sicherheitsschlüssel verwenden** klicken. In einem Browser, der den Schlüssel schon kennt, erscheint die Abfrage von selbst.
5. Auch einmal die Anmeldung mit einem Einmalcode testen. Erst danach die SSH-Sitzung schließen.

## Aktualisieren

Die neue Datei auf demselben Weg wie bei der Installation einspielen. Schlüssel und Einstellungen bleiben erhalten, danach muss nichts neu eingeschaltet werden.

## Hinter einem Tunnel oder Reverse-Proxy

Das ist möglich, aber nicht nötig. Webmin selbst muss hinter dem Proxy bereits funktionieren. Für die Passkeys gilt:

- Im Modul die öffentliche Adresse eintragen, wie sie der Browser zeigt. Sie darf von Name und Port abweichen, unter denen Webmin lauscht.
- `/passkey/challenge.cgi` und `/passkey/login.js` dürfen nicht gesperrt, zwischengespeichert oder verändert werden, sonst ist keine Anmeldung mit Schlüssel möglich.
- Unter jeder anderen Adresse bietet die Anmeldung nur den Einmalcode an.

## Rechte

Wer das Modul zugeteilt bekommt, verwaltet nur seine eigenen Schlüssel. Einstellungen und fremde Schlüssel sind Administratoren vorbehalten, die die Rechte aller Webmin-Benutzer ändern dürfen. Ausnahmen lassen sich in Webmin unter **Webmin-Benutzer** (englisch: **Webmin Users**) beim jeweiligen Benutzer für dieses Modul festlegen.

## Ausschalten und entfernen

In der Passkey-Anmeldung auf **Bei der Anmeldung ausschalten** klicken. Beim Löschen des Moduls in Webmin geschieht das automatisch. Die registrierten Schlüssel bleiben in `/etc/webmin/passkey` erhalten.

## Notfall

Passkeys bei der Anmeldung ohne Zugang zu Webmin abschalten, als root:

    sed -i '/^twofactor_wrapper=/d' /etc/webmin/miniserv.conf

    systemctl restart webmin

Danach gelten wieder nur Passwort und Einmalcode, auch wenn das Modulverzeichnis fehlt. Die registrierten Schlüssel bleiben erhalten. Wieder einschalten geht im Modul.

Ein verlorener Schlüssel muss im Modul gelöscht werden. Die Zwei-Faktor-Anmeldung eines Benutzers aus- und wieder einzuschalten, entfernt ihn nicht.
