<?php

/**
 * Eigenstaendige Pruefungen (ohne PHPUnit, ohne Netz, ohne installiertes Net_DNS2):
 *
 *   php tests/dns_checker_test.php
 *
 * Net_DNS2 ist durch einen Nachbau ersetzt, der Antworten aus $GLOBALS['dns']
 * liefert und jede Abfrage mit den benutzten Nameservern mitschreibt.
 */

declare(strict_types=1);

// phpcs:disable
class Net_DNS2_Exception extends Exception {}
class Net_DNS2_RR
{
    public string $nsdname = '';
    public string $address = '';
    public string $cname = '';
}
class Net_DNS2_RR_NS extends Net_DNS2_RR {}
class Net_DNS2_RR_A extends Net_DNS2_RR {}
class Net_DNS2_RR_AAAA extends Net_DNS2_RR {}
class Net_DNS2_RR_CNAME extends Net_DNS2_RR {}
class Net_DNS2_Packet_Response
{
    public array $answer = [];
}
class Net_DNS2_Resolver
{
    public function __construct(private array $options) {}

    public function query(string $name, string $type): Net_DNS2_Packet_Response
    {
        $GLOBALS['queries'][] = [$name, $type, $this->options['nameservers']];
        $fields = ['NS' => 'nsdname', 'A' => 'address', 'AAAA' => 'address', 'CNAME' => 'cname'];
        $response = new Net_DNS2_Packet_Response();
        foreach ($GLOBALS['dns']["{$name} {$type}"] ?? [] as $value) {
            $class = 'Net_DNS2_RR_' . $type;
            $record = new $class();
            $record->{$fields[$type]} = $value;
            $response->answer[] = $record;
        }
        if ($response->answer === []) {
            throw new Net_DNS2_Exception('NXDOMAIN');
        }

        return $response;
    }
}

require __DIR__ . '/../src/PublicIp.php';
require __DIR__ . '/../src/DnsChecker.php';

use AccountDesk\DnsCheck\DnsChecker;
use AccountDesk\DnsCheck\PublicIp;

$failures = 0;
$checks = 0;
$assert = static function (bool $condition, string $label) use (&$failures, &$checks): void {
    $checks++;
    echo $condition ? "ok   {$label}\n" : "FAIL {$label}\n";
    $failures += $condition ? 0 : 1;
};

/** Prueft help.kunde.test und liefert [Ergebnis, Nameserver der CNAME-Abfrage oder null]. */
$run = static function (array $dns): array {
    $GLOBALS['dns'] = $dns + ['help.kunde.test CNAME' => ['my.accountdesk.test.']];
    $GLOBALS['queries'] = [];
    $result = (new DnsChecker())->cnamePointsTo('help.kunde.test', 'my.accountdesk.test');
    foreach ($GLOBALS['queries'] as [, $type, $nameservers]) {
        if ($type === 'CNAME') {
            return [$result, $nameservers];
        }
    }

    return [$result, null];
};

// --- Adressen ---------------------------------------------------------------
foreach ([
    '0.0.0.0', '10.0.0.1', '100.64.0.1', '127.0.0.1', '169.254.169.254', '172.16.0.1', '172.31.255.255',
    '192.168.1.1', '198.19.0.1', '224.0.0.1', '255.255.255.255', '::', '::1', '::ffff:10.0.0.1', '64:ff9b::a00:1',
    '2001::1', '2001:db8::1', '2002:7f00:1::', '3fff::1', 'fd00::1', 'fe80::1', 'ff02::1', '', 'ns.kunde.test',
] as $ip) {
    $assert(!PublicIp::check($ip), "nicht oeffentlich: '{$ip}'");
}
foreach (['1.1.1.1', '100.128.0.1', '172.32.0.1', '223.255.255.1', '2606:4700::1111', '2a01:4f8::1'] as $ip) {
    $assert(PublicIp::check($ip), "oeffentlich: {$ip}");
}

// --- Ablauf -----------------------------------------------------------------
[$result, $nameservers] = $run([
    'kunde.test NS' => ['ns1.kunde.test.'],
    'ns1.kunde.test A' => ['93.184.216.34'],
    'ns1.kunde.test AAAA' => ['2a01:4f8::1'],
]);
$assert($result, 'CNAME ueber oeffentliche Nameserver wird gefunden');
$assert($nameservers === ['93.184.216.34', '2a01:4f8::1'], 'IPv4 und IPv6 des Nameservers werden benutzt');

[$result, $nameservers] = $run([
    'kunde.test NS' => ['ns1.kunde.test.', '127.0.0.1'],
    'ns1.kunde.test A' => ['10.0.0.5', '169.254.169.254'],
    'ns1.kunde.test AAAA' => ['::1'],
]);
$assert(!$result && $nameservers === null, 'nur interne Nameserver: keine CNAME-Abfrage');

[$result, $nameservers] = $run([
    'kunde.test NS' => ['ns1.kunde.test.', 'ns2.kunde.test.'],
    'ns1.kunde.test A' => ['10.0.0.5'],
    'ns2.kunde.test A' => ['93.184.216.34'],
]);
$assert($result && $nameservers === ['93.184.216.34'], 'interne Adresse faellt weg, oeffentliche bleibt');

$dns = ['kunde.test NS' => []];
for ($i = 1; $i <= 50; $i++) {
    $dns['kunde.test NS'][] = "ns{$i}.kunde.test.";
}
$run($dns);
$lookups = count(array_filter($GLOBALS['queries'], static fn(array $query): bool => $query[1] === 'A'));
$assert($lookups === 8, "50 Nameserver-Namen: hoechstens 8 aufgeloest ({$lookups})");

$dns['ns1.kunde.test A'] = array_map(static fn(int $i): string => "93.184.216.{$i}", range(1, 40));
[$result, $nameservers] = $run($dns);
$assert($result && count((array) $nameservers) === 8, '40 Adressen: hoechstens 8 Nameserver');

echo "\n{$checks} Pruefungen, {$failures} Fehler\n";
exit($failures === 0 ? 0 : 1);
