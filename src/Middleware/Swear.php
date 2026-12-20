<?php

namespace Akaunting\Firewall\Middleware;

use Akaunting\Firewall\Abstracts\Middleware;

class Swear extends Middleware
{
    public function getPatterns()
    {
        $patterns = [];

        if (! $words = config('firewall.middleware.' . $this->middleware . '.words')) {
            return $patterns;
        }

        foreach ((array) $words as $word) {
            if (($word = trim((string) $word)) === '') {
                continue;
            }

            // Words are matched as written, not as patterns, and as whole words
            $patterns[] = '#(?<!\w)' . preg_quote($word, '#') . '(?!\w)#iu';
        }

        return $patterns;
    }
}
