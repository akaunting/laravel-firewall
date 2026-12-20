<?php

namespace Akaunting\Firewall\Middleware;

use Akaunting\Firewall\Abstracts\Middleware;

class Rfi extends Middleware
{
    /**
     * Matches a remote URL left after the URLs of this site and the configured
     * exceptions are taken out, when it has the shape of an inclusion payload,
     * after OWASP CRS rules 931100 and 931120:
     *
     * - an IP address as host, in any notation, i.e. http://203.0.113.5/x
     * - a trailing question mark or null byte, which cuts off the suffix the
     *   app appends, i.e. http://attacker.test/shell.txt?
     *
     * Ordinary links, such as a customer's website, pass. Set "strict" to block
     * every remote URL instead.
     *
     * The remote content is never fetched: doing so would let anyone make the
     * server request any URL, internal ones included.
     */
    public function pregMatch(string $pattern, mixed $value): int
    {
        if (! parent::pregMatch($pattern, $value)) {
            return 0;
        }

        if (config('firewall.middleware.' . $this->middleware . '.strict', false)) {
            return 1;
        }

        return $this->hasSuspiciousUrl((string) $value) ? 1 : 0;
    }

    protected function hasSuspiciousUrl(string $value): bool
    {
        $value = mb_scrub($value, 'UTF-8');

        $found = preg_match_all('#(?:https?|ftps?)://[^\s"\'<>`]+#i', $value, $matches);

        if ($found === false) {
            return true;
        }

        foreach ($matches[0] as $url) {
            if ($this->isSuspiciousUrl($url)) {
                return true;
            }
        }

        return false;
    }

    protected function isSuspiciousUrl(string $url): bool
    {
        // Trailing question mark or null byte
        if (preg_match('#[?\x00]$#', $url)) {
            return true;
        }

        if (! preg_match('#^[a-z]+://(?:[^/?\#@]*@)?(\[[^\]]*\]|[^/?\#:]*)#i', $url, $match)) {
            return true;
        }

        $host = $match[1];

        // IPv6 literal
        if (str_starts_with($host, '[')) {
            return true;
        }

        // IPv4 in dotted, decimal, octal or hex notation, i.e. 203.0.113.5, 3405803781 or 0xcb.0.0x71.5
        return (bool) preg_match('#^(?:0x[0-9a-f]+|\d+)(?:\.(?:0x[0-9a-f]+|\d+)){0,3}\.?$#i', $host);
    }

    public function prepareInput($value)
    {
        if (! is_string($value)) {
            return $value;
        }

        return $this->applyExceptions($value);
    }

    protected function applyExceptions($string)
    {
        $exceptions = (array) config('firewall.middleware.' . $this->middleware . '.exceptions', []);

        $domain = $this->request->getHost();

        $exceptions[] = 'http://' . $domain;
        $exceptions[] = 'https://' . $domain;
        $exceptions[] = 'http://&';
        $exceptions[] = 'https://&';

        foreach ($exceptions as $exception) {
            $exception = (string) $exception;

            if ($exception === '') {
                continue;
            }

            $regex = '#' . preg_quote($exception, '#');

            // An exception that ends in a host name must not also take out the
            // start of a longer one, i.e. https://example.com.attacker.test or
            // https://example.com@attacker.test
            if (ctype_alnum(substr($exception, -1))) {
                $regex .= '(?![\w.@-])';
            }

            $string = preg_replace($regex . '#i', '', $string) ?? $string;
        }

        return $string;
    }
}
