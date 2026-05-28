<?php

declare(strict_types=1);

require __DIR__ . '/vendor/autoload.php';

use AccountDesk\DnsCheck\DnsChecker;

// Aufruf: php example.php <domain> <erwartetes-cname-ziel>
$domain         = $argv[1] ?? 'my.domain.eu';
$expectedTarget = $argv[2] ?? 'cname.accountdesk.example';

$checker = new DnsChecker(["1.1.1.1"]);

// echo "Autoritative Nameserver fuer {$domain}:\n";
// $nameservers = $checker->findAuthoritativeNameservers($domain);
// if ($nameservers === []) {
//     echo "  (keine gefunden)\n";
// } else {
//     foreach ($nameservers as $ns) {
//         echo "  - {$ns}\n";
//     }
// }

// echo "\nAktuelle CNAME-Ziele (ungecached, direkt vom autoritativen NS):\n";
// $targets = $checker->resolveCnameAuthoritative($domain);
// if ($targets === []) {
//     echo "  (kein CNAME gesetzt)\n";
// } else {
//     foreach ($targets as $target) {
//         echo "  - {$target}\n";
//     }
// }

$time = microtime(true);
//echo "\nZeigt {$domain} per CNAME auf {$expectedTarget}? ";
echo $checker->cnamePointsTo($domain, $expectedTarget) ? "JA\n" : "NEIN\n";
echo microtime(true) - $time;