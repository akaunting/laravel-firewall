<?php

namespace Akaunting\Firewall\Middleware;

use Akaunting\Firewall\Abstracts\Middleware;
use Akaunting\Firewall\Events\AttackDetected;

class Referrer extends Middleware
{
    public function check($patterns)
    {
        $status = false;

        if (! $blocked = config('firewall.middleware.' . $this->middleware . '.blocked')) {
            return $status;
        }

        $status = $this->isBlocked((string) $this->request->server('HTTP_REFERER'), (array) $blocked);

        if ($status) {
            $log = $this->log();

            event(new AttackDetected($log));
        }

        return $status;
    }

    /**
     * Whether the referrer is listed: a full URL matches as written, a domain
     * matches the referrers of that domain and its subdomains.
     */
    protected function isBlocked(string $referrer, array $blocked): bool
    {
        if ($referrer === '') {
            return false;
        }

        $host = strtolower((string) parse_url($referrer, PHP_URL_HOST));

        foreach ($blocked as $entry) {
            $entry = trim((string) $entry);

            if ($entry === '') {
                continue;
            }

            if ($referrer === $entry) {
                return true;
            }

            if (($host === '') || str_contains($entry, '/')) {
                continue;
            }

            $domain = strtolower($entry);

            if (($host === $domain) || str_ends_with($host, '.' . $domain)) {
                return true;
            }
        }

        return false;
    }
}
