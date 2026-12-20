<?php

namespace Akaunting\Firewall\Support;

use Illuminate\Support\Str;

/**
 * Hides the values of sensitive fields before a request is written to the log.
 */
class Masker
{
    public const MASK = '******';

    /**
     * Used when the config leaves the list out.
     */
    public const DEFAULT_FIELDS = [
        '*password*',
        '*token*',
        '*secret*',
        '*api_key*',
        '*apikey*',
        'card*number',
        'cvc',
        'cvv',
        'pin',
    ];

    /**
     * @param  array  $fields  Field names, dot paths or patterns, matched case insensitively,
     *                         i.e. 'password', 'user.phone' or '*token*'
     */
    public function __construct(protected array $fields = self::DEFAULT_FIELDS)
    {
        $this->fields = array_map(fn ($field) => strtolower((string) $field), $fields);
    }

    public function array(array $input, array $path = []): array
    {
        foreach ($input as $key => $value) {
            $current = array_merge($path, [(string) $key]);

            if ($this->isSensitive($current)) {
                $input[$key] = static::MASK;
            } elseif (is_array($value)) {
                $input[$key] = $this->array($value, $current);
            }
        }

        return $input;
    }

    /**
     * Mask the query string of a URL, leaving the rest as it is.
     */
    public function url(string $url): string
    {
        $parts = explode('?', $url, 2);

        if (count($parts) < 2) {
            return $url;
        }

        [$query, $fragment] = array_pad(explode('#', $parts[1], 2), 2, null);

        parse_str($query, $values);

        $masked = $parts[0] . '?' . http_build_query($this->array($values), '', '&', PHP_QUERY_RFC3986);

        return ($fragment !== null) ? $masked . '#' . $fragment : $masked;
    }

    public function isSensitive(array $path): bool
    {
        if (empty($this->fields)) {
            return false;
        }

        $names = [strtolower((string) end($path)), strtolower(implode('.', $path))];

        foreach ($this->fields as $field) {
            foreach ($names as $name) {
                if (($field === $name) || Str::is($field, $name)) {
                    return true;
                }
            }
        }

        return false;
    }
}
