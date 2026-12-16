<?php

namespace Akaunting\Firewall;

use Akaunting\Firewall\Abstracts\Middleware;
use Illuminate\Http\Request;
use InvalidArgumentException;

class Firewall
{
    /**
     * The middleware that match request values against patterns.
     */
    public const PATTERN_MIDDLEWARE = [
        'lfi' => \Akaunting\Firewall\Middleware\Lfi::class,
        'php' => \Akaunting\Firewall\Middleware\Php::class,
        'rfi' => \Akaunting\Firewall\Middleware\Rfi::class,
        'session' => \Akaunting\Firewall\Middleware\Session::class,
        'sqli' => \Akaunting\Firewall\Middleware\Sqli::class,
        'swear' => \Akaunting\Firewall\Middleware\Swear::class,
        'xss' => \Akaunting\Firewall\Middleware\Xss::class,
    ];

    /**
     * Whether a value would be refused by a middleware's patterns, i.e. to check
     * the rows of an imported file the way the forms are checked:
     *
     *     Firewall::matches('xss', $description, 'description')
     *
     * The value is checked as the middleware checks a request field: with its
     * patterns, its "inputs" only and except lists, decoded when it normalizes,
     * and refused when a pattern can not be applied. Nested arrays are checked
     * by their own keys. Nothing is logged and no IP is blocked, and whether the
     * middleware is enabled, or applies to the current route, is up to the caller.
     *
     * @param  string  $middleware  A key of PATTERN_MIDDLEWARE, or a class extending one
     * @param  string|int|null  $field  The field name, for the inputs lists
     */
    public static function matches(string $middleware, mixed $value, string|int|null $field = null, ?Request $request = null): bool
    {
        return static::middleware($middleware)->inspect($value, $field, $request ?? request());
    }

    /**
     * The middleware instance, named after the pattern middleware it is or extends,
     * so a subclass uses the settings of the middleware it extends.
     */
    public static function middleware(string $middleware): Middleware
    {
        $name = strtolower($middleware);
        $class = static::PATTERN_MIDDLEWARE[$name] ?? null;

        if (! $class && is_subclass_of($middleware, Middleware::class)) {
            foreach (static::PATTERN_MIDDLEWARE as $key => $pattern_class) {
                if (! is_a($middleware, $pattern_class, true)) {
                    continue;
                }

                $name = $key;
                $class = $middleware;

                break;
            }
        }

        if (! $class) {
            throw new InvalidArgumentException('Firewall middleware [' . $middleware . '] does not match values against patterns.');
        }

        $instance = app($class);
        $instance->middleware = $name;

        return $instance;
    }
}
