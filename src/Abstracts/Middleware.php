<?php

namespace Akaunting\Firewall\Abstracts;

use Akaunting\Firewall\Events\AttackDetected;
use Akaunting\Firewall\Support\Normalizer;
use Akaunting\Firewall\Traits\Helper;
use Closure;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Redirect;
use Illuminate\Support\Facades\Response;

abstract class Middleware
{
    use Helper;

    /**
     * The default of the "normalize" setting, for configs that leave it out.
     */
    protected bool $normalize = false;

    /**
     * The default of the "inputs.keys" setting, for configs that leave it out.
     */
    protected bool $inspectKeys = true;

    /**
     * Normalized values of this request, keyed by the value as sent.
     */
    protected array $normalized = [];

    /**
     * Handle an incoming request.
     *
     * @param \Illuminate\Http\Request $request
     * @param \Closure $next
     * @return mixed
     */
    public function handle($request, Closure $next)
    {
        $skip = $this->skip($request);

        // Headers and cookies come with every method, so only the method does not skip them
        if ($skip && ! $this->isSkippedByMethodOnly()) {
            return $next($request);
        }

        if (! $skip && $this->check($this->getPatterns())) {
            return $this->respond(config('firewall.responses.block'));
        }

        if ($this->checkHeadersAndCookies($this->getPatterns())) {
            return $this->respond(config('firewall.responses.block'));
        }

        return $next($request);
    }

    /**
     * Whether the request was skipped only because of its method.
     */
    protected function isSkippedByMethodOnly(): bool
    {
        return ! $this->isDisabled() && ! $this->isWhitelist() && ! $this->isRoute() && ! $this->isMethod();
    }

    /**
     * Match the headers listed in the "headers" setting, and the cookies when
     * the "cookies" setting is on, against the patterns. Configs that leave
     * the settings out check neither.
     */
    public function checkHeadersAndCookies($patterns): bool
    {
        $values = [];

        foreach ((array) config('firewall.middleware.' . $this->middleware . '.headers', []) as $name) {
            $name = strtolower(trim((string) $name));
            $value = ($name !== '') ? $this->request->headers->get($name) : null;

            if (is_string($value) && ($value !== '')) {
                $values['_header'][$name] = $value;
            }
        }

        if (config('firewall.middleware.' . $this->middleware . '.cookies', false)) {
            foreach ($this->request->cookies->all() as $name => $value) {
                if ((is_string($value) && ($value !== '')) || is_array($value)) {
                    $values['_cookie'][$name] = $value;
                }
            }
        }

        if (empty($values) || empty($patterns)) {
            return false;
        }

        foreach ($values as $source => $items) {
            foreach ($items as $name => $value) {
                foreach ($patterns as $pattern) {
                    if (! $this->matchesAny($pattern, $value)) {
                        continue;
                    }

                    $this->log_extra = [$source => [$name => $value]];

                    event(new AttackDetected($this->log()));

                    $this->log_extra = [];

                    return true;
                }
            }
        }

        return false;
    }

    /**
     * Whether a value, or any value inside it, matches the pattern; the
     * "inputs" lists are for request fields, not headers and cookies.
     */
    protected function matchesAny($pattern, $value): bool
    {
        if (is_array($value)) {
            foreach ($value as $item) {
                if ($this->matchesAny($pattern, $item)) {
                    return true;
                }
            }

            return false;
        }

        return is_string($value) && ($value !== '') && $this->matchValue($pattern, $value);
    }

    public function skip($request)
    {
        $this->prepare($request);

        if ($this->isDisabled()) {
            return true;
        }

        if ($this->isWhitelist()) {
            return true;
        }

        if (! $this->isMethod()) {
            return true;
        }

        if ($this->isRoute()) {
            return true;
        }

        return false;
    }

    public function prepare($request)
    {
        $this->request = $request;
        $this->middleware = strtolower((new \ReflectionClass($this))->getShortName());
        $this->user_id = auth()->id() ?: 0;
    }

    /**
     * Whether a value matches the patterns of this middleware, without logging
     * or blocking anything. See \Akaunting\Firewall\Firewall::matches().
     */
    public function inspect(mixed $value, string|int|null $field = null, ?Request $request = null): bool
    {
        $this->request = $request ?? request();
        $this->middleware ??= strtolower((new \ReflectionClass($this))->getShortName());

        $path = ($field !== null) ? [(string) $field] : [];

        if (is_scalar($value)) {
            $value = (string) $value;
        }

        if (! is_array($value) && ! is_string($value)) {
            return false;
        }

        foreach ($this->getPatterns() as $pattern) {
            if ($this->match($pattern, $value, $path)) {
                return true;
            }
        }

        return false;
    }

    public function getPatterns()
    {
        return config('firewall.middleware.' . $this->middleware . '.patterns', []);
    }

    public function check($patterns)
    {
        $log = null;

        foreach ($patterns as $pattern) {
            if (! $match = $this->match($pattern, $this->request->input())) {
                continue;
            }

            $log = $this->log();

            event(new AttackDetected($log));

            break;
        }

        if ($log) {
            return true;
        }

        return false;
    }

    /**
     * Match the request values, and their keys, against one pattern.
     *
     * @param  array  $path  The keys above $input, for the "inputs" lists
     */
    public function match($pattern, $input, array $path = [])
    {
        if (! is_array($input) && ! is_string($input)) {
            return 0;
        }

        if (! is_array($input)) {
            return $this->isInputPath($path) ? $this->matchValue($pattern, $input) : 0;
        }

        foreach ($input as $key => $value) {
            $current = array_merge($path, [(string) $key]);

            if (! $this->isInputPath($current, null, ! is_array($value))) {
                continue;
            }

            // A field name is request data too, i.e. ?<script>=1
            if (is_string($key) && $this->inspectsKeys() && $this->isInputPath($current) && $this->matchValue($pattern, $key)) {
                return 1;
            }

            if (empty($value)) {
                continue;
            }

            $result = is_array($value)
                ? $this->match($pattern, $value, $current)
                : $this->matchValue($pattern, $value);

            if ($result) {
                return $result;
            }
        }

        return 0;
    }

    /**
     * Whether field names are matched too, by the "inputs.keys" setting.
     */
    public function inspectsKeys(): bool
    {
        return (bool) config('firewall.middleware.' . $this->middleware . '.inputs.keys', $this->inspectKeys);
    }

    /**
     * Match one value, as sent and, when the middleware normalizes, decoded.
     *
     * Neither pass covers the other: decoding catches java&#115;cript:, but it
     * also strips the tab in <div<TAB>onclick=...>, which browsers accept as an
     * attribute separator, so only the value as sent shows that one.
     */
    public function matchValue($pattern, $value): int
    {
        $value = $this->prepareInput($value);

        if ($this->pregMatch($pattern, $value)) {
            return 1;
        }

        if (! is_string($value) || ($value === '') || ! $this->normalizes()) {
            return 0;
        }

        // The value is decoded once per request, not once per pattern
        $normalized = $this->normalized[$value] ??= (new Normalizer())->normalize($value);

        if ($normalized === $value) {
            return 0;
        }

        return $this->pregMatch($pattern, $normalized);
    }

    /**
     * Whether values are also matched decoded, see matchValue().
     */
    public function normalizes(): bool
    {
        return (bool) config('firewall.middleware.' . $this->middleware . '.normalize', $this->normalize);
    }

    public function prepareInput($value)
    {
        return $value;
    }

    /**
     * Match a pattern without failing open.
     *
     * preg_match() returns false instead of 0 when it can not finish, i.e. on
     * invalid UTF-8 with the /u modifier or when the backtrack limit is hit, so
     * one stray byte would hide a payload. Invalid bytes are replaced and the
     * value matched again; any other error counts as a match.
     */
    public function pregMatch(string $pattern, mixed $value): int
    {
        if (! is_scalar($value)) {
            return 0;
        }

        $value = (string) $value;

        $result = @preg_match($pattern, $value);

        if (($result === false) && (preg_last_error() === PREG_BAD_UTF8_ERROR)) {
            $result = @preg_match($pattern, mb_scrub($value, 'UTF-8'));
        }

        return ($result === 0) ? 0 : 1;
    }

    public function respond($response, $data = [])
    {
        if ($response['code'] == 200) {
            return '';
        }

        if ($view = $response['view']) {
            return Response::view($view, $data, $response['code']);
        }

        if ($redirect = $response['redirect']) {
            if (($this->middleware == 'ip') && $this->request->is($redirect)) {
                abort($response['code'], trans('firewall::responses.block.message'));
            }

            return Redirect::to($redirect);
        }

        if ($response['abort']) {
            abort($response['code'], trans('firewall::responses.block.message'));
        }

        if (array_key_exists('exception', $response)) {
            if ($exception = $response['exception']) {
                throw new $exception();
            }
        }

        // API clients get the message the way they read it
        if ($this->request->expectsJson()) {
            return Response::json(['message' => trans('firewall::responses.block.message')], $response['code']);
        }

        return Response::make(trans('firewall::responses.block.message'), $response['code']);
    }
}
