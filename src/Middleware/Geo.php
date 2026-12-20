<?php

namespace Akaunting\Firewall\Middleware;

use Akaunting\Firewall\Abstracts\Middleware;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Str;
use Throwable;

class Geo extends Middleware
{
    public function check($patterns)
    {
        $places = ['continents', 'regions', 'countries', 'cities'];

        if ($this->isEmpty($places)) {
            return false;
        }

        // Local and private addresses have no location to look up
        if (! filter_var($this->ip(), FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE)) {
            return false;
        }

        if (! $location = $this->getLocation()) {
            return config('firewall.middleware.' . $this->middleware . '.on_failure', 'allow') === 'block';
        }

        foreach ($places as $place) {
            if (! $this->isFiltered($location, $place)) {
                continue;
            }

            return true;
        }

        return false;
    }

    protected function isEmpty($places)
    {
        foreach ($places as $place) {
            if (! $list = config('firewall.middleware.' . $this->middleware . '.' . $place)) {
                continue;
            }

            if (empty($list['allow']) && empty($list['block'])) {
                continue;
            }

            return false;
        }

        return true;
    }

    protected function isFiltered($location, $place)
    {
        if (! $list = config('firewall.middleware.' . $this->middleware . '.' . $place)) {
            return false;
        }

        $s_place = Str::singular($place);

        if (! empty($list['allow']) && ! in_array((string) $location->$s_place, (array) $list['allow'])) {
            return true;
        }

        if (in_array((string) $location->$s_place, (array) $list['block'])) {
            return true;
        }

        return false;
    }

    protected function getLocation()
    {
        $location = new \stdClass();
        $location->continent = $location->country = $location->region = $location->city = null;

        $service = config('firewall.middleware.' . $this->middleware . '.service');

        $ttl = (int) config('firewall.middleware.' . $this->middleware . '.cache', 24 * 60 * 60);

        if ($ttl <= 0) {
            return $this->$service($location);
        }

        $key = 'firewall:geo:' . $service . ':' . $this->ip();

        if (is_array($cached = Cache::get($key))) {
            return $cached['location'] ? (object) $cached['location'] : false;
        }

        $location = $this->$service($location);

        // Failures are remembered for a minute only, so a service that is down
        // does not hold every request up to its timeout, nor stay unused for long
        Cache::put($key, ['location' => $location ? (array) $location : false], $location ? $ttl : min($ttl, 60));

        return $location;
    }

    protected function ipapi($location)
    {
        $response = $this->getResponse('http://ip-api.com/json/' . $this->ip() . '?fields=continent,country,regionName,city');

        if (!is_object($response) || empty($response->country) || empty($response->city)) {
            return false;
        }

        $location->continent = $response->continent ?? null;
        $location->country = $response->country;
        $location->region = $response->regionName ?? null;
        $location->city = $response->city;

        return $location;
    }

    protected function extremeiplookup($location)
    {
        $response = $this->getResponse('https://extreme-ip-lookup.com/json/' . $this->ip());

        if (!is_object($response) || empty($response->country) || empty($response->city)) {
            return false;
        }

        $location->continent = $response->continent ?? null;
        $location->country = $response->country;
        $location->region = $response->region ?? null;
        $location->city = $response->city;

        return $location;
    }

    protected function ipstack($location)
    {
        $response = $this->getResponse('https://api.ipstack.com/' . $this->ip() . '?access_key=' . $this->key('ipstack'));

        if (!is_object($response) || empty($response->country_name) || empty($response->region_name)) {
            return false;
        }

        $location->continent = $response->continent_name ?? null;
        $location->country = $response->country_name;
        $location->region = $response->region_name;
        $location->city = $response->city ?? null;

        return $location;
    }

    protected function ipdata($location)
    {
        $response = $this->getResponse('https://api.ipdata.co/' . $this->ip() . '?api-key=' . $this->key('ipdata'));

        if (! is_object($response) || empty($response->country_name) || empty($response->region_name)) {
            return false;
        }

        $location->continent = $response->continent_name ?? null;
        $location->country = $response->country_name;
        $location->region = $response->region_name;
        $location->city = $response->city ?? null;

        return $location;
    }

    protected function ipinfo($location)
    {
        $response = $this->getResponse('https://ipinfo.io/' . $this->ip() . '/geo?token=' . $this->key('ipinfo'));

        if (! is_object($response) || empty($response->country) || empty($response->city)) {
            return false;
        }

        $location->country = $response->country;
        $location->region = $response->region ?? null;
        $location->city = $response->city;

        return $location;
    }

    public function ipregistry($location)
    {
        $url = 'https://api.ipregistry.co/' . $this->ip() . '?key=' . $this->key('ipregistry');

        $response = $this->getResponse($url);

        if (! is_object($response) || empty($response->location->country->name)) {
            return false;
        }

        $location->continent = $response->location->continent->name ?? null;
        $location->country = $response->location->country->name;
        $location->country_code = $response->location->country->code ?? null;
        $location->region = $response->location->region->name ?? null;
        $location->city = $response->location->city ?? null;
        $location->timezone = $response->time_zone->id ?? null;
        $location->currency_code = $response->currency->code ?? null;

        $location->is_eu = $response->location->in_eu ?? null;

        if (! empty($response->location->language->code) && ! empty($response->location->country->code)) {
            $location->language_code = $response->location->language->code . '-' . $response->location->country->code;
        }

        return $location;
    }

    public function ip2locationio($location)
    {
        $url = 'https://api.ip2location.io/?ip=' . $this->ip();

        if ($key = $this->key('ip2locationio')) {
            $url .= '&key=' . $key;
        }

        $response = $this->getResponse($url);

        if (! is_object($response) || empty($response->country_name)) {
            return false;
        }

        $location->country = $response->country_name;
        $location->country_code = $response->country_code ?? null;
        $location->region = $response->region_name ?? null;
        $location->city = $response->city_name ?? null;
        $location->latitude = $response->latitude ?? null;
        $location->longitude = $response->longitude ?? null;
        $location->zipcode = $response->zip_code ?? null;
        $location->timezone = $response->time_zone ?? null;
        $location->asn = $response->asn ?? null;
        $location->as = $response->as ?? null;

        return $location;
    }

    protected function internetdata($location)
    {
        $url = 'https://api.internetdata.io/' . $this->ip();

        if ($key = $this->key('internetdata')) {
            $url .= '?apikey=' . $key;
        }

        $response = $this->getResponse($url);

        if (! is_object($response) || empty($response->location->country_name)) {
            return false;
        }

        $location->continent = $response->location->continent_name ?? null;
        $location->country = $response->location->country_name;
        $location->country_code = $response->location->country ?? null;
        $location->region = $response->location->region ?? null;
        $location->city = $response->location->city ?? null;
        $location->timezone = $response->location->timezone ?? null;
        $location->currency_code = $response->location->currency_code ?? null;

        return $location;
    }

    /**
     * The API key of a service.
     *
     * Read from the config, as env() returns nothing once the config is cached;
     * configs published before the keys were added there still read the env.
     */
    protected function key(string $service): ?string
    {
        $keys = config('firewall.middleware.' . $this->middleware . '.keys');

        if (is_array($keys) && array_key_exists($service, $keys)) {
            return $keys[$service] ?: null;
        }

        $env = [
            'ipstack' => 'IPSTACK_KEY',
            'ipdata' => 'IPDATA_KEY',
            'ipinfo' => 'IPINFO_KEY',
            'ipregistry' => 'IPREGISTRY_KEY',
            'ip2locationio' => 'IP2LOCATIONIO_KEY',
            'internetdata' => 'INTERNETDATA_KEY',
        ];

        $key = env($env[$service] ?? '');

        // ipdata used to read the ipstack key
        if (! $key && $service === 'ipdata') {
            $key = env('IPSTACK_KEY');
        }

        return $key ?: null;
    }

    protected function getResponse($url)
    {
        try {
            $response = Http::timeout(3)->connectTimeout(3)->get($url)->object();
        } catch (Throwable $e) {
            $response = null;
        }

        return $response;
    }
}
