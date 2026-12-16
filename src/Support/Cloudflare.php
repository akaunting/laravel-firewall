<?php

namespace Akaunting\Firewall\Support;

use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\IpUtils;

class Cloudflare
{
    /**
     * Cloudflare's published edge ranges, see https://www.cloudflare.com/ips/
     */
    public const RANGES = [
        '173.245.48.0/20',
        '103.21.244.0/22',
        '103.22.200.0/22',
        '103.31.4.0/22',
        '141.101.64.0/18',
        '108.162.192.0/18',
        '190.93.240.0/20',
        '188.114.96.0/20',
        '197.234.240.0/22',
        '198.41.128.0/17',
        '162.158.0.0/15',
        '104.16.0.0/13',
        '104.24.0.0/14',
        '172.64.0.0/13',
        '131.0.72.0/22',
        '2400:cb00::/32',
        '2606:4700::/32',
        '2803:f800::/32',
        '2405:b500::/32',
        '2405:8100::/32',
        '2a06:98c0::/29',
        '2c0f:f248::/32',
    ];

    /**
     * The visitor IP Cloudflare passed on, or null when it should not be used.
     *
     * @param  string  $mode  'verify' uses the header only when the request comes from a Cloudflare edge,
     *                        'trust' always uses it, anything else ignores it.
     */
    public static function visitorIp(Request $request, string $mode): ?string
    {
        if (! in_array($mode, ['verify', 'trust'], true)) {
            return null;
        }

        $header = $request->header('CF-Connecting-IP');

        if (! is_string($header) || ! filter_var($header, FILTER_VALIDATE_IP)) {
            return null;
        }

        if (($mode === 'verify') && ! IpUtils::checkIp((string) $request->ip(), static::RANGES)) {
            return null;
        }

        return $header;
    }
}
