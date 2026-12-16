<?php

namespace Akaunting\Firewall\Middleware;

use Akaunting\Firewall\Abstracts\Middleware;

class Rfi extends Middleware
{
    /**
     * A value matches when it still contains a remote URL after the URLs of
     * this site and the configured exceptions are taken out.
     *
     * The remote content is never fetched: doing so would let anyone make the
     * server request any URL, internal ones included.
     */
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
