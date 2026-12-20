<?php

namespace Akaunting\Firewall\Middleware;

use Akaunting\Firewall\Abstracts\Middleware;

class Php extends Middleware
{
    public function match($pattern, $input)
    {
        $result = false;

        if (! is_array($input) && ! is_string($input)) {
            return false;
        }

        if (! is_array($input)) {
            return $this->startsWith($input, $pattern);
        }

        foreach ($input as $key => $value) {
            if (empty($value)) {
                continue;
            }

            if (is_array($value)) {
                if (! $result = $this->match($pattern, $value)) {
                    continue;
                }

                break;
            }

            if (! $this->isInput($key)) {
                continue;
            }

            if (! $result = $this->startsWith($value, $pattern)) {
                continue;
            }

            break;
        }

        return $result;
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
