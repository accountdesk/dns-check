<?php

declare(strict_types=1);

namespace AccountDesk\DnsCheck;

use Net_DNS2_Exception;
use Net_DNS2_Packet_Response;
use Net_DNS2_Resolver;
use Net_DNS2_RR;
use Net_DNS2_RR_A;
use Net_DNS2_RR_AAAA;
use Net_DNS2_RR_CNAME;
use Net_DNS2_RR_NS;

/**
 * Prueft DNS-Records (CNAME) fuer Custom-Domain-Verifizierung.
 *
 * Statt rekursive Resolver (8.8.8.8 o.ae.) zu fragen, wird der autoritative
 * Nameserver der Zone direkt befragt. Das umgeht positives UND negatives
 * Caching und liefert frisch gesetzte Records sofort.
 */
final class DnsChecker
{
    /**
     * Obergrenze fuer Nameserver-Namen und -Adressen je Pruefung. Beides bestimmt
     * die gepruefte Zone, also der Kunde; jeder autoritative NS antwortet gleich.
     */
    private const MAX_NAMESERVERS = 8;

    /**
     * @param string[] $bootstrapNameservers Resolver, um die autoritativen NS
     *        zu finden. NS-Records aendern sich kaum, deren Caching ist unkritisch.
     */
    public function __construct(
        private readonly array $bootstrapNameservers = ['1.1.1.1', '8.8.8.8'],
        private readonly int $timeoutSeconds = 5,
    ) {}

    /**
     * Prueft, ob $domain per CNAME auf $expectedTarget zeigt.
     */
    public function cnamePointsTo(string $domain, string $expectedTarget): bool
    {
        $expected = $this->normalize($expectedTarget);

        foreach ($this->resolveCnameAuthoritative($domain) as $target) {
            if ($this->normalize($target) !== $expected) {
                continue;
            }

            return true;
        }

        return false;
    }

    /**
     * Liefert die aktuell beim autoritativen NS gesetzten CNAME-Ziele (ungecached).
     *
     * @return string[]
     */
    private function resolveCnameAuthoritative(string $domain): array
    {
        $nameserverIps = $this->authoritativeNameserverIps($domain);
        if ($nameserverIps === []) {
            return [];
        }

        try {
            $response = $this->makeResolver($nameserverIps)->query($domain, 'CNAME');
        } catch (Net_DNS2_Exception) {
            return [];
        }

        $targets = [];
        foreach ($this->answerRecords($response) as $record) {
            if (!$record instanceof Net_DNS2_RR_CNAME) {
                continue;
            }

            $targets[] = (string) $record->cname;
        }

        return $targets;
    }

    /**
     * Findet die autoritativen Nameserver der Zone von $domain, indem vom FQDN
     * aufwaerts nach NS-Records gesucht wird (z.B. my.domain.eu -> domain.eu).
     *
     * @return string[]
     */
    private function findAuthoritativeNameservers(string $domain): array
    {
        $resolver = $this->makeResolver($this->bootstrapNameservers);
        $labels = explode('.', rtrim(trim($domain), '.'));

        while (count($labels) >= 2) {
            $zone = implode('.', $labels);

            try {
                $response = $resolver->query($zone, 'NS');

                $hasCname = false;
                $nameservers = [];
                foreach ($this->answerRecords($response) as $record) {
                    if ($record instanceof Net_DNS2_RR_CNAME) {
                        $hasCname = true;
                        continue;
                    }
                    if ($record instanceof Net_DNS2_RR_NS) {
                        $nameservers[] = rtrim((string) $record->nsdname, '.');
                    }
                }

                // Ist dieser Name selbst ein CNAME, ist er kein Zone-Apex. Manche
                // Resolver folgen dem CNAME und liefern die NS der ZIEL-Zone mit -
                // die wollen wir nicht. Daher in dem Fall eine Ebene hoeher gehen.
                if (!$hasCname && $nameservers !== []) {
                    return $nameservers;
                }
            // @mago-expect lint:no-empty-catch-clause - Auf dieser Zonen-Ebene gibt es
            // keine delegierte Zone; die Schleife geht bewusst eine Ebene hoeher.
            } catch (Net_DNS2_Exception) {
            }

            array_shift($labels);
        }

        return [];
    }

    /**
     * Ermittelt die autoritativen Nameserver einer Domain und loest deren
     * Hostnamen zu IP-Adressen auf. Net_DNS2 akzeptiert als Nameserver nur IPs.
     *
     * Namen und Adressen stammen aus der Zone des Kunden: nur oeffentliche
     * Adressen, hoechstens MAX_NAMESERVERS Namen und Adressen.
     *
     * @return string[] IP-Adressen
     */
    private function authoritativeNameserverIps(string $domain): array
    {
        $hostnames = $this->findAuthoritativeNameservers($domain);
        if ($hostnames === []) {
            return [];
        }

        $resolver = $this->makeResolver($this->bootstrapNameservers);
        $ips = [];

        foreach (array_slice(array_unique($hostnames), 0, self::MAX_NAMESERVERS) as $host) {
            if (count($ips) >= self::MAX_NAMESERVERS) {
                break;
            }

            if (filter_var($host, FILTER_VALIDATE_IP) !== false) {
                if (PublicIp::check($host)) {
                    $ips[$host] = $host;
                }
                continue;
            }

            foreach (['A', 'AAAA'] as $ipType) {
                try {
                    $response = $resolver->query($host, $ipType);
                } catch (Net_DNS2_Exception) {
                    continue;
                }
                foreach ($this->answerRecords($response) as $record) {
                    if (!$record instanceof Net_DNS2_RR_A && !$record instanceof Net_DNS2_RR_AAAA) {
                        continue;
                    }

                    $ip = (string) $record->address;
                    if (PublicIp::check($ip)) {
                        $ips[$ip] = $ip;
                    }
                }
            }
        }

        return array_slice(array_values($ips), 0, self::MAX_NAMESERVERS);
    }

    /**
     * Net_DNS2 typisiert die answer-Section nicht (public $answer = []), wodurch
     * der Analyzer dort nur `mixed` sieht. Hier einmal zentral als Liste von
     * RR-Objekten typisiert, damit die Aufrufer type-safe iterieren koennen.
     *
     * @return list<Net_DNS2_RR>
     */
    private function answerRecords(Net_DNS2_Packet_Response $response): array
    {
        /** @var list<Net_DNS2_RR> */
        return $response->answer;
    }

    /**
     * @param string[] $nameservers IP-Adressen
     */
    private function makeResolver(array $nameservers): Net_DNS2_Resolver
    {
        return new Net_DNS2_Resolver([
            'nameservers' => array_values($nameservers),
            'timeout' => $this->timeoutSeconds,
        ]);
    }

    private function normalize(string $host): string
    {
        return strtolower(rtrim(trim($host), '.'));
    }
}
