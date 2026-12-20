# Web Application Firewall (WAF) package for Laravel

![Downloads](https://img.shields.io/packagist/dt/akaunting/laravel-firewall)
![Tests](https://img.shields.io/github/actions/workflow/status/akaunting/laravel-firewall/tests.yml?label=tests)
[![StyleCI](https://github.styleci.io/repos/197242392/shield?style=flat&branch=master)](https://styleci.io/repos/197242392)
[![License](https://img.shields.io/github/license/akaunting/laravel-firewall)](LICENSE.md)

This package intends to protect your Laravel app from different type of attacks such as XSS, SQLi, RFI, LFI, User Agent, and a lot more. It will also block repeated attacks and send notification via email and/or slack when attack is detected. Furthermore, it will log failed logins and block the IP after a number of attempts.

Note: Some middleware classes (i.e. Xss) are empty as the `Middleware` abstract class that they extend does all of the job, dynamically. In short, they all works ;)

## Requirements

- PHP 8.2 - 8.5
- Laravel 10 - 13

## Getting Started

### 1. Install

Run the following command:

```bash
composer require akaunting/laravel-firewall
```

### 2. Publish

Publish configuration, language, and migrations

```bash
php artisan vendor:publish --tag=firewall
```

### 3. Database

Create db tables

```bash
php artisan migrate
```

### 4. Configure

You can change the firewall settings of your app from `config/firewall.php` file

## Usage

Middlewares are already defined so should just add them to routes. The `firewall.all` middleware applies all the middlewares available in the `all_middleware` array of config file.

```php
Route::group(['middleware' => 'firewall.all'], function () {
    Route::get('/', 'HomeController@index');
});
```

You can apply each middleware per route. For example, you can allow only whitelisted IPs to access admin:

```php
Route::group(['middleware' => 'firewall.whitelist'], function () {
    Route::get('/admin', 'AdminController@index');
});
```

Or you can get notified when anyone NOT in `whitelist` access admin, by adding it to the `inspections` config:

```php
Route::group(['middleware' => 'firewall.url'], function () {
    Route::get('/admin', 'AdminController@index');
});
```

Available middlewares applicable to routes:

```php
firewall.all

firewall.agent
firewall.bot
firewall.geo
firewall.ip
firewall.lfi
firewall.php
firewall.referrer
firewall.rfi
firewall.session
firewall.sqli
firewall.swear
firewall.url
firewall.whitelist
firewall.xss
```

You may also define `routes` for each middleware in `config/firewall.php` and apply that middleware or `firewall.all` at the top of all routes.

### Headers and cookies

Attacks also come in headers, such as a script in the `User-Agent` that shows up later in an admin panel, and in cookies. The `headers` setting of a middleware lists the headers it checks, and `cookies` turns checking the cookies on:

| Middleware | Headers | Cookies |
|---|---|---|
| `xss` | `user-agent`, `referer` | on |
| `lfi`, `php` | `user-agent` | on |
| `sqli`, `rfi` | none | off |

They are checked on every method, whatever the `methods` setting, and `inputs` lists do not apply to them. `sqli` and `rfi` leave them out, as their patterns match ordinary cookies and referrers, such as words like `select` or a URL. Configs published before these settings check no headers or cookies until the settings are added.

### Geo

The `geo` middleware finds the location of an IP with the service set in `middleware.geo.service`. Keys of the services that need one go to `.env`, i.e. `IPINFO_KEY`, and are listed under `middleware.geo.keys`. Locations are cached for a day, and local or private IPs are never looked up. When the location cannot be found, the request is allowed, or blocked if `on_failure` is set to `block`.

### Checking values yourself

Data that does not come in as request fields, such as the rows of an imported file, can be checked with the same patterns:

```php
use Akaunting\Firewall\Firewall;

if (Firewall::matches('xss', $row['description'], 'description')) {
    // refuse the row
}
```

It works for the `lfi`, `php`, `rfi`, `session`, `sqli`, `swear` and `xss` middleware, and follows their `inputs` lists and `normalize` setting. Arrays are checked by their own keys. Nothing is logged or blocked, and checking whether the middleware is enabled is left to you.

### Blocking IPs

IPs are blocked automatically once they reach the `auto_block` attempts of a middleware, and unblocked after its `period` by the `firewall:unblockip` command, which runs on the `cron` schedule. The commands below block and unblock by hand:

```bash
php artisan firewall:block 203.0.113.7
php artisan firewall:unblockip 203.0.113.7
php artisan firewall:list
```

IPs blocked by hand stay blocked until they are unblocked. Every block fires the `Akaunting\Firewall\Events\IpBlocked` event, with the `ip` record and the `log` that caused it, or `null` when blocked by hand.

### Responses

Blocked requests get the `responses.block` config: a view, a redirect, an abort or an exception. Without any of them, they get the message as text, or as JSON for requests that expect JSON, such as API calls.

## Notifications

Firewall will send a notification as soon as an attack has been detected. Emails entered in `notifications.email.to` config must be valid Laravel users in order to send notifications. Check out the Notifications documentation of Laravel for further information.

The domain in the notifications is taken from the `app.url` config, so it is right for queued notifications and cannot be changed by the `Host` header of the attacker.

Besides mail and Slack, notifications can be sent through any channel, such as a class of your own, by adding it to the `notifications` config:

```php
'teams' => [
    'enabled' => true,
    'via' => \App\Notifications\Channels\TeamsChannel::class,
    'to' => env('FIREWALL_TEAMS_TO'),
    'queue' => 'default',
],
```

The channel gets the attack from `$notification->toArray($notifiable)`, with the `domain`, `middleware`, `ip`, `url`, `user_id` and `message` keys, and the `to` setting from `$notifiable->routeNotificationFor(TeamsChannel::class, $notification)`.

To keep a flood of requests from turning into a flood of notifications, the same IP and middleware notify once every 5 minutes, and at most 10 notifications are sent a minute. Both can be changed with the `notifications_throttle` config.

## Logs

Values of sensitive fields, such as passwords, tokens and card numbers, are masked before a request is logged. The fields are listed in the `log.mask` config.

The `firewall:prune` command deletes the logs older than `log.prune_after` days, except the ones of blocked IPs, and runs daily when `cron.enabled` is on.

## Changelog

Please see [Releases](../../releases) for more information on what has changed recently.

## Contributing

Pull requests are more than welcome. You must follow the PSR coding standards.

## Security

Please review [our security policy](https://github.com/akaunting/laravel-firewall/security/policy) on how to report security vulnerabilities.

## Credits

- [Denis Duliçi](https://github.com/denisdulici)
- [Cüneyt Şentürk](https://github.com/cuneytsenturk)
- [All Contributors](../../contributors)

## License

The MIT License (MIT). Please see [LICENSE](LICENSE.md) for more information.
