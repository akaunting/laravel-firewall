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

        if (! $location = $this->getLocation()) {
            return false;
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

        $location->continent = $response->continent;
        $location->country = $response->country;
        $location->region = $response->regionName;
        $location->city = $response->city;

        return $location;
    }

    protected function extremeiplookup($location)
    {
        $response = $this->getResponse('https://extreme-ip-lookup.com/json/' . $this->ip());

        if (!is_object($response) || empty($response->country) || empty($response->city)) {
            return false;
        }

        $location->continent = $response->continent;
        $location->country = $response->country;
        $location->region = $response->region;
        $location->city = $response->city;

        return $location;
    }

    protected function ipstack($location)
    {
        $response = $this->getResponse('https://api.ipstack.com/' . $this->ip() . '?access_key=' . env('IPSTACK_KEY'));

        if (!is_object($response) || empty($response->country_name) || empty($response->region_name)) {
            return false;
        }

        $location->continent = $response->continent_name;
        $location->country = $response->country_name;
        $location->region = $response->region_name;
        $location->city = $response->city;

        return $location;
    }

    protected function ipdata($location)
    {
        $response = $this->getResponse('https://api.ipdata.co/' . $this->ip() . '?api-key=' . env('IPSTACK_KEY'));

        if (! is_object($response) || empty($response->country_name) || empty($response->region_name)) {
            return false;
        }

        $location->continent = $response->continent_name;
        $location->country = $response->country_name;
        $location->region = $response->region_name;
        $location->city = $response->city;

        return $location;
    }

    protected function ipinfo($location)
    {
        $response = $this->getResponse('https://ipinfo.io/' . $this->ip() . '/geo?token=' . env('IPINFO_KEY'));

        if (! is_object($response) || empty($response->country) || empty($response->city)) {
            return false;
        }

        $location->country = $response->country;
        $location->region = $response->region;
        $location->city = $response->city;

        return $location;
    }

    public function ipregistry($location)
    {
        $url = 'https://api.ipregistry.co/' . $this->ip() . '?key=' . env('IPREGISTRY_KEY');

        $response = $this->getResponse($url);

        if (! is_object($response) || empty($response->location)) {
            return false;
        }

        $location->continent = $response->location->continent->name;
        $location->country = $response->location->country->name;
        $location->country_code = $response->location->country->code;
        $location->region = $response->location->region->name;
        $location->city = $response->location->city;
        $location->timezone = $response->time_zone->id;
        $location->currency_code = $response->currency->code;

        $location->is_eu = $response->location->in_eu;

        if (! empty($response->location->language->code)) {
            $location->language_code = $response->location->language->code . '-' . $response->location->country->code;
        }

        return $location;
    }

    public function ip2locationio($location)
    {
        $url = 'https://api.ip2location.io/?ip=' . $this->ip();

        if ($key = env('IP2LOCATIONIO_KEY')) {
            $url .= '&key=' . $key;
        }

        $response = $this->getResponse($url);

        if (! is_object($response) || empty($response->country_name)) {
            return false;
        }

        $location->country = $response->country_name;
        $location->country_code = $response->country_code;
        $location->region = $response->region_name;
        $location->city = $response->city_name;
        $location->latitude = $response->latitude;
        $location->longitude = $response->longitude;
        $location->zipcode = $response->zip_code;
        $location->timezone = $response->time_zone;
        $location->asn = $response->asn;
        $location->as = $response->as;

        return $location;
    }

    protected function internetdata($location)
    {
        $url = 'https://api.internetdata.io/' . $this->ip();

        if ($key = env('INTERNETDATA_KEY')) {
            $url .= '?apikey=' . $key;
        }

        $response = $this->getResponse($url);

        if (! is_object($response) || empty($response->location->country_name)) {
            return false;
        }

        $location->continent = $response->location->continent_name;
        $location->country = $response->location->country_name;
        $location->country_code = $response->location->country;
        $location->region = $response->location->region ?? null;
        $location->city = $response->location->city ?? null;
        $location->timezone = $response->location->timezone;
        $location->currency_code = $response->location->currency_code;

        return $location;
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
