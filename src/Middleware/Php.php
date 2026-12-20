<?php

namespace Akaunting\Firewall\Middleware;

use Akaunting\Firewall\Abstracts\Middleware;

class Php extends Middleware
{
    /**
     * Wrappers only work at the start of a path, so match them there instead
     * of as regular expressions.
     */
    public function pregMatch(string $pattern, mixed $value): int
    {
        return $this->startsWith($value, $pattern) ? 1 : 0;
    }

    /**
     * Whether the value starts with the wrapper, ignoring the whitespace and
     * control characters before it, which are trimmed away later on.
     */
    protected function startsWith($value, $pattern): bool
    {
        if (! is_scalar($value)) {
            return false;
        }

        $value = preg_replace('/^[\x00-\x20]+/', '', (string) $value) ?? (string) $value;

        return stripos($value, (string) $pattern) === 0;
    }
}
