<?php

namespace Akaunting\Firewall\Traits;

use Akaunting\Firewall\Models\Log;
use Akaunting\Firewall\Support\Cloudflare;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\IpUtils;

trait Helper
{
    public Request|string|array|null $request = null;
    public string|null $middleware = null;
    public int|null $user_id = null;

    public function isEnabled($middleware = null)
    {
        $middleware = $middleware ?? $this->middleware;

        return config('firewall.middleware.' . $middleware . '.enabled', config('firewall.enabled'));
    }

    public function isDisabled($middleware = null)
    {
        return ! $this->isEnabled($middleware);
    }

    public function isWhitelist()
    {
        return IpUtils::checkIp($this->ip(), config('firewall.whitelist'));
    }

    public function isMethod($middleware = null)
    {
        $middleware = $middleware ?? $this->middleware;

        if (! $methods = config('firewall.middleware.' . $middleware . '.methods')) {
            return false;
        }

        if (in_array('all', $methods)) {
            return true;
        }

        return in_array(strtolower($this->request->method()), $methods);
    }

    public function isRoute($middleware = null)
    {
        $middleware = $middleware ?? $this->middleware;

        if (! $routes = config('firewall.middleware.' . $middleware . '.routes')) {
            return false;
        }

        $except = array_filter((array) ($routes['except'] ?? []));
        $only = array_filter((array) ($routes['only'] ?? []));

        if (! empty($except) && $this->request->is(...$except)) {
            return true;
        }

        // Skip the routes that match none of the "only" patterns, not each one in turn
        if (! empty($only) && ! $this->request->is(...$only)) {
            return true;
        }

        return false;
    }

    public function isInput($name, $middleware = null)
    {
        $middleware = $middleware ?? $this->middleware;

        if (! $inputs = config('firewall.middleware.' . $middleware . '.inputs')) {
            return true;
        }

        if (! empty($inputs['only']) && ! in_array((string) $name, (array) $inputs['only'])) {
            return false;
        }

        return ! in_array((string) $name, (array) $inputs['except']);
    }

    public function log($middleware = null, $user_id = null, $level = 'medium')
    {
        $middleware = $middleware ?? $this->middleware;
        $user_id = $user_id ?? $this->user_id;

        $model = config('firewall.models.log', Log::class);

        $input = urldecode(http_build_query($this->request->input()));

        return $model::create([
            'ip' => $this->ip(),
            'level' => $level,
            'middleware' => $middleware,
            'user_id' => $user_id,
            'url' => $this->request->fullUrl(),
            'referrer' => substr((string) $this->request->server('HTTP_REFERER'), 0, 191) ?: 'NULL',
            'request' => substr($input, 0, config('firewall.log.max_request_size')),
        ]);
    }

    public function ip()
    {
        $mode = config('firewall.cloudflare', 'verify');

        // Older configs had no setting, and booleans read better in .env files
        if (is_bool($mode)) {
            $mode = $mode ? 'verify' : 'off';
        }

        return Cloudflare::visitorIp($this->request, (string) $mode) ?? $this->request->ip();
    }
}
