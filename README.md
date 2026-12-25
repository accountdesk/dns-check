# accountdesk/dns-check

CNAME-/Domain-Verifizierung über autoritative Nameserver (cache-arm) für Custom-Domain-Flows.

Statt rekursive Resolver (z.B. `8.8.8.8`) zu fragen, wird der autoritative Nameserver der Zone direkt befragt. Das umgeht positives **und** negatives DNS-Caching und liefert frisch gesetzte Records sofort – ideal, um zu prüfen, ob ein Kunde seine Custom-Domain bereits korrekt per CNAME konfiguriert hat.

## Anforderungen

- PHP >= 8.1
- [mikepultz/netdns2](https://packagist.org/packages/mikepultz/netdns2) ^1.5 (wird automatisch mitinstalliert)

## Installation

```bash
composer require accountdesk/dns-check
```

## Verwendung

```php
use AccountDesk\DnsCheck\DnsChecker;

$checker = new DnsChecker();

if ($checker->cnamePointsTo('my.kundendomain.de', 'cname.accountdesk.example')) {
    // CNAME ist korrekt gesetzt – Custom-Domain verifiziert
}
```

Der Konstruktor ist optional konfigurierbar:

```php
$checker = new DnsChecker(
    bootstrapNameservers: ['1.1.1.1', '8.8.8.8'], // Resolver zum Auffinden der autoritativen NS
    timeoutSeconds: 5,
);
```

- `bootstrapNameservers` werden nur genutzt, um die autoritativen Nameserver der Zone zu finden (NS-Records ändern sich kaum, deren Caching ist unkritisch).
- Die eigentliche CNAME-Prüfung erfolgt anschließend direkt gegen den autoritativen Nameserver, ungecached.

## Funktionsweise

1. Ausgehend vom FQDN wird Label für Label aufwärts nach NS-Records gesucht (`my.domain.eu` → `domain.eu`), um die zuständige Zone und ihre autoritativen Nameserver zu finden.
2. Deren Hostnamen werden zu IP-Adressen aufgelöst (Net_DNS2 akzeptiert als Nameserver nur IPs). Die Namen stammen aus der geprüften Zone – verwendet werden deshalb nur öffentliche Adressen (keine privaten, Loopback-, Link-Local-Adressen usw.) und höchstens 8.
3. Die CNAME-Abfrage geht direkt an diese autoritativen Nameserver – am Cache vorbei.

Der Vergleich ist case-insensitiv und ignoriert einen abschließenden Punkt (FQDN-Notation).

## Entwicklung

Tests (ohne Netz und ohne installierte Abhängigkeiten):

```bash
php tests/dns_checker_test.php
```

Linting und statische Analyse via [mago](https://mago.carthage.software):

```bash
mago lint
mago analyze
```
