<?php

declare(strict_types=1);

namespace AccountDesk\DnsCheck;

/**
 * Erkennt oeffentliche Unicast-Adressen (SSRF-Schutz fuer Adressen aus fremdem DNS).
 */
final class PublicIp
{
    /** Nicht oeffentliche IPv4-Netze (privat, Loopback, Link-Local, CGNAT, Doku, Multicast ...) */
    private const BLOCKED_IPV4 = [
        '0.0.0.0/8',
        '10.0.0.0/8',
        '100.64.0.0/10',
        '127.0.0.0/8',
        '169.254.0.0/16',
        '172.16.0.0/12',
        '192.0.0.0/24',
        '192.0.2.0/24',
        '192.88.99.0/24',
        '192.168.0.0/16',
        '198.18.0.0/15',
        '198.51.100.0/24',
        '203.0.113.0/24',
        '224.0.0.0/3',
    ];

    /**
     * Ausnahmen innerhalb von 2000::/3. Alles ausserhalb davon (Loopback, ULA,
     * Link-Local, IPv4-mapped, NAT64 ...) gilt ohnehin als nicht oeffentlich.
     */
    private const BLOCKED_IPV6 = ['2001::/23', '2001:db8::/32', '2002::/16', '3fff::/20'];

    /**
     * Ist $ip eine oeffentliche Unicast-Adresse? Alles andere ist kein gueltiger
     * Nameserver: Die Adresse kommt aus dem DNS des Kunden und darf keine Abfragen
     * in interne Netze lenken.
     */
    public static function check(string $ip): bool
    {
        $bin = filter_var($ip, FILTER_VALIDATE_IP) === false ? false : inet_pton($ip);
        if ($bin === false) {
            return false;
        }

        $isIpv6 = strlen($bin) === 16;
        if ($isIpv6 && !self::inNetwork($bin, '2000::/3')) {
            return false;
        }

        foreach ($isIpv6 ? self::BLOCKED_IPV6 : self::BLOCKED_IPV4 as $network) {
            if (self::inNetwork($bin, $network)) {
                return false;
            }
        }

        return true;
    }

    /**
     * @param string $bin Adresse im Format von inet_pton()
     */
    private static function inNetwork(string $bin, string $network): bool
    {
        [$address, $prefix] = explode('/', $network, 2);
        $net = inet_pton($address);
        if ($net === false || strlen($net) !== strlen($bin)) {
            return false;
        }

        $bytes = (int) $prefix >> 3;
        if (substr($bin, 0, $bytes) !== substr($net, 0, $bytes)) {
            return false;
        }

        $bits = (int) $prefix % 8;
        if ($bits === 0) {
            return true;
        }

        $mask = (0xff << (8 - $bits)) & 0xff;

        return (ord($bin[$bytes]) & $mask) === (ord($net[$bytes]) & $mask);
    }
}
