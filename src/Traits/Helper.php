<?php

namespace Akaunting\Firewall\Traits;

use Akaunting\Firewall\Models\Log;
use Akaunting\Firewall\Support\Cloudflare;
use Akaunting\Firewall\Support\Masker;
use Illuminate\Http\Request;
use Illuminate\Support\Str;
use Symfony\Component\HttpFoundation\IpUtils;

trait Helper
{
    public Request|string|array|null $request = null;
    public string|null $middleware = null;
    public int|null $user_id = null;

    /**
     * Fields to mask in the log on top of the "log.mask" setting.
     */
    public array $mask_fields = [];

    /**
     * Values to log next to the request input, i.e. the header or cookie that matched.
     */
    public array $log_extra = [];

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
        // Entries of FIREWALL_WHITELIST may come with spaces, i.e. '1.2.3.4, 5.6.7.8'
        $whitelist = array_filter(array_map('trim', array_map('strval', (array) config('firewall.whitelist'))));

        if (empty($whitelist)) {
            return false;
        }

        return IpUtils::checkIp((string) $this->ip(), array_values($whitelist));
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
        return $this->isInputPath([(string) $name], $middleware);
    }

    /**
     * Whether the field at this path is checked, by the "inputs" only and except
     * lists. A list entry covers a field when it names the field itself, i.e.
     * 'bio', its path, i.e. 'user.bio' or 'items.*.description', or one of its
     * parents, i.e. 'user'.
     *
     * @param  array  $path  The keys from the top of the request, i.e. ['user', 'bio']
     * @param  bool  $leaf  False for a field holding more fields: the "only" list may
     *                      name one of them, so only the "except" list applies
     */
    public function isInputPath(array $path, $middleware = null, bool $leaf = true)
    {
        $middleware = $middleware ?? $this->middleware;

        if (empty($path) || ! $inputs = config('firewall.middleware.' . $middleware . '.inputs')) {
            return true;
        }

        $names = [(string) end($path)];
        $parents = [];

        foreach ($path as $key) {
            $parents[] = (string) $key;
            $names[] = implode('.', $parents);
        }

        $covers = function ($list) use ($names) {
            foreach ((array) $list as $entry) {
                foreach ($names as $name) {
                    if (((string) $entry === $name) || Str::is((string) $entry, $name)) {
                        return true;
                    }
                }
            }

            return false;
        };

        if ($leaf && ! empty($inputs['only']) && ! $covers($inputs['only'])) {
            return false;
        }

        return ! $covers($inputs['except'] ?? []);
    }

    public function log($middleware = null, $user_id = null, $level = 'medium')
    {
        $middleware = $middleware ?? $this->middleware;
        $user_id = $user_id ?? $this->user_id;

        $model = config('firewall.models.log', Log::class);

        $masker = new Masker(array_merge((array) config('firewall.log.mask', Masker::DEFAULT_FIELDS), $this->mask_fields));

        $input = urldecode(http_build_query($masker->array(array_merge($this->request->input(), $this->log_extra))));

        return $model::create([
            'ip' => $this->ip(),
            'level' => $level,
            'middleware' => $middleware,
            'user_id' => $user_id,
            'url' => $masker->url($this->request->fullUrl()),
            'referrer' => substr($masker->url((string) $this->request->server('HTTP_REFERER')), 0, 191) ?: 'NULL',
            'request' => substr($input, 0, config('firewall.log.max_request_size', 2048)),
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
