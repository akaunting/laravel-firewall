<?php

return [

    'enabled' => env('FIREWALL_ENABLED', true),

    'whitelist' => explode(',', env('FIREWALL_WHITELIST', '')),

    /*
    | How to read the visitor IP when the app is behind Cloudflare:
    |
    | verify: use the CF-Connecting-IP header only when the request comes from a Cloudflare edge IP
    | trust:  always use the header, only when the server can not be reached without Cloudflare
    | off:    ignore the header, i.e. not behind Cloudflare, or TrustProxies already resolves the IP
    */
    'cloudflare' => env('FIREWALL_CLOUDFLARE', 'verify'),

    'models' => [
        'user' => '\App\Models\User',
        // 'log' => '\App\Models\YourLogModel',
        // 'ip' => '\App\Models\YourIpModel',
    ],

    'log' => [
        'max_request_size' => 2048,

        // Fields whose values are not written to the log: names, dot paths or patterns, case insensitive
        'prune_after' => 30, // days to keep the logs of IPs that are not blocked, 0 to keep them all

        'mask' => [
            '*password*',
            '*token*',
            '*secret*',
            '*api_key*',
            '*apikey*',
            'card*number',
            'cvc',
            'cvv',
            'pin',
        ],
    ],

    'cron' => [
        'enabled' => env('FIREWALL_CRON_ENABLED', true),
        'expression' => env('FIREWALL_CRON_EXPRESSION', '* * * * *'),
    ],

    'responses' => [

        'block' => [
            'view' => env('FIREWALL_BLOCK_VIEW', null),
            'redirect' => env('FIREWALL_BLOCK_REDIRECT', null),
            'abort' => env('FIREWALL_BLOCK_ABORT', false),
            'code' => env('FIREWALL_BLOCK_CODE', 403),
            //'exception' => \Akaunting\Firewall\Exceptions\AccessDenied::class,
        ],

    ],

    'notifications' => [

        'mail' => [
            'enabled' => env('FIREWALL_EMAIL_ENABLED', false),
            'name' => env('FIREWALL_EMAIL_NAME', 'Laravel Firewall'),
            'from' => env('FIREWALL_EMAIL_FROM', 'firewall@mydomain.com'),
            'to' => env('FIREWALL_EMAIL_TO', 'admin@mydomain.com'),
            'queue' => env('FIREWALL_EMAIL_QUEUE', 'default'),
        ],

        'slack' => [
            'enabled' => env('FIREWALL_SLACK_ENABLED', false),
            'emoji' => env('FIREWALL_SLACK_EMOJI', ':fire:'),
            'from' => env('FIREWALL_SLACK_FROM', 'Laravel Firewall'),
            'to' => env('FIREWALL_SLACK_TO'), // webhook url
            'channel' => env('FIREWALL_SLACK_CHANNEL', null), // set null to use the default channel of webhook
            'queue' => env('FIREWALL_SLACK_QUEUE', 'default'),
        ],

        // Any other channel, i.e. a class of your own that gets the attack from toArray()
        // and its route from $notifiable->routeNotificationFor(TeamsChannel::class, $notification)
        // 'teams' => [
        //     'enabled' => env('FIREWALL_TEAMS_ENABLED', false),
        //     'via' => \App\Notifications\Channels\TeamsChannel::class,
        //     'to' => env('FIREWALL_TEAMS_TO'),
        //     'queue' => env('FIREWALL_TEAMS_QUEUE', 'default'),
        // ],

    ],

    'notifications_throttle' => [
        'same_ip' => 5 * 60, // seconds before the same IP and middleware notify again, 0 to notify on every attack
        'per_minute' => 10, // at most this many notifications a minute in total, 0 for no limit
    ],

    'all_middleware' => [
        'firewall.ip',
        'firewall.agent',
        'firewall.bot',
        'firewall.geo',
        'firewall.lfi',
        'firewall.php',
        'firewall.referrer',
        'firewall.rfi',
        'firewall.session',
        'firewall.sqli',
        'firewall.swear',
        'firewall.xss',
        //'App\Http\Middleware\YourCustomRule',
    ],

    'middleware' => [

        'ip' => [
            'enabled' => env('FIREWALL_MIDDLEWARE_IP_ENABLED', env('FIREWALL_ENABLED', true)),

            'methods' => ['all'],

            'routes' => [
                'only' => [], // i.e. 'contact'
                'except' => [], // i.e. 'admin/*'
            ],
        ],

        'agent' => [
            'enabled' => env('FIREWALL_MIDDLEWARE_AGENT_ENABLED', env('FIREWALL_ENABLED', true)),

            'methods' => ['all'],

            'routes' => [
                'only' => [], // i.e. 'contact'
                'except' => [], // i.e. 'admin/*'
            ],

            // Names as detected by Akaunting\Firewall\Support\Agent, i.e. browser(), platform() and is()
            'browsers' => [
                'allow' => [], // i.e. 'Chrome', 'Firefox'
                'block' => [], // i.e. 'IE'
            ],

            'platforms' => [
                'allow' => [], // i.e. 'Ubuntu', 'Windows'
                'block' => [], // i.e. 'OS X'
            ],

            'devices' => [
                'allow' => [], // i.e. 'Desktop', 'Mobile'
                'block' => [], // i.e. 'Tablet'
            ],

            'properties' => [
                'allow' => [], // i.e. 'Gecko', 'Version/5.1.7'
                'block' => [], // i.e. 'AppleWebKit'
            ],

            'auto_block' => [
                'attempts' => 5,
                'frequency' => 1 * 60, // 1 minute
                'period' => 30 * 60, // 30 minutes
            ],
        ],

        'bot' => [
            'enabled' => env('FIREWALL_MIDDLEWARE_BOT_ENABLED', env('FIREWALL_ENABLED', true)),

            'methods' => ['all'],

            'routes' => [
                'only' => [], // i.e. 'contact'
                'except' => [], // i.e. 'admin/*'
            ],

            // https://github.com/JayBizzle/Crawler-Detect/blob/master/raw/Crawlers.txt
            'crawlers' => [
                'allow' => [], // i.e. 'GoogleSites', 'GuzzleHttp'
                'block' => [], // i.e. 'Holmes'
            ],

            'auto_block' => [
                'attempts' => 5,
                'frequency' => 1 * 60, // 1 minute
                'period' => 30 * 60, // 30 minutes
            ],
        ],

        'geo' => [
            'enabled' => env('FIREWALL_MIDDLEWARE_GEO_ENABLED', env('FIREWALL_ENABLED', true)),

            'methods' => ['all'],

            'routes' => [
                'only' => [], // i.e. 'contact'
                'except' => [], // i.e. 'admin/*'
            ],

            'continents' => [
                'allow' => [], // i.e. 'Africa'
                'block' => [], // i.e. 'Europe'
            ],

            'regions' => [
                'allow' => [], // i.e. 'California'
                'block' => [], // i.e. 'Nevada'
            ],

            'countries' => [
                'allow' => [], // i.e. 'Albania'
                'block' => [], // i.e. 'Madagascar'
            ],

            'cities' => [
                'allow' => [], // i.e. 'Istanbul'
                'block' => [], // i.e. 'London'
            ],

            'cache' => 24 * 60 * 60, // seconds to remember the location of an IP, 0 to look it up on every request

            // ipapi, extremeiplookup, ipstack, ipdata, ipinfo, ipregistry, ip2locationio, internetdata
            // internetdata: continents and countries work without a key, set INTERNETDATA_KEY for regions and cities
            'service' => 'ipapi',

            'keys' => [
                'ipstack' => env('IPSTACK_KEY'),
                'ipdata' => env('IPDATA_KEY'),
                'ipinfo' => env('IPINFO_KEY'),
                'ipregistry' => env('IPREGISTRY_KEY'),
                'ip2locationio' => env('IP2LOCATIONIO_KEY'),
                'internetdata' => env('INTERNETDATA_KEY'),
            ],

            // What to do when the location of an IP cannot be found, i.e. the service is down:
            // 'allow' lets the request pass, 'block' blocks it while any list is set
            'on_failure' => 'allow',

            'auto_block' => [
                'attempts' => 3,
                'frequency' => 5 * 60, // 5 minutes
                'period' => 30 * 60, // 30 minutes
            ],
        ],

        'lfi' => [
            'enabled' => env('FIREWALL_MIDDLEWARE_LFI_ENABLED', env('FIREWALL_ENABLED', true)),

            'methods' => ['get', 'delete'],

            'routes' => [
                'only' => [], // i.e. 'contact'
                'except' => [], // i.e. 'admin/*'
            ],

            'inputs' => [
                'only' => [], // i.e. 'first_name', 'user.bio', 'items.*.name' or 'user' for all its fields
                'except' => [], // i.e. 'password'
                'keys' => true, // field names too, i.e. ?<script>=1
            ],

            // Headers to check on every method, i.e. 'user-agent', 'referer', and whether to check the cookies
            'headers' => ['user-agent'],
            'cookies' => true,

            // Also match the values decoded, i.e. ..%2f
            'normalize' => true,

            'patterns' => [
                '#\.\/#is',
                '#\.\.\\\\#s', // ..\ on Windows
                '#(?:^|[\\\\/])(?:etc[\\\\/](?:passwd|shadow|group|hosts)|proc[\\\\/]self[\\\\/])|\b(?:win|boot|system)\.ini\b#i',
            ],

            'auto_block' => [
                'attempts' => 3,
                'frequency' => 5 * 60, // 5 minutes
                'period' => 30 * 60, // 30 minutes
            ],
        ],

        'login' => [
            'enabled' => env('FIREWALL_MIDDLEWARE_LOGIN_ENABLED', env('FIREWALL_ENABLED', true)),

            'auto_block' => [
                'attempts' => 5,
                'frequency' => 1 * 60, // 1 minute
                'period' => 30 * 60, // 30 minutes
            ],
        ],

        'php' => [
            'enabled' => env('FIREWALL_MIDDLEWARE_PHP_ENABLED', env('FIREWALL_ENABLED', true)),

            'methods' => ['get', 'post', 'delete'],

            'routes' => [
                'only' => [], // i.e. 'contact'
                'except' => [], // i.e. 'admin/*'
            ],

            'inputs' => [
                'only' => [], // i.e. 'first_name', 'user.bio', 'items.*.name' or 'user' for all its fields
                'except' => [], // i.e. 'password'
                'keys' => true, // field names too, i.e. ?<script>=1
            ],

            // Headers to check on every method, i.e. 'user-agent', 'referer', and whether to check the cookies
            'headers' => ['user-agent'],
            'cookies' => true,

            'patterns' => [
                'bzip2://',
                'compress.bzip2://',
                'compress.zlib://',
                'expect://',
                'file://',
                'glob://',
                'phar://',
                'php://',
                'ogg://',
                'rar://',
                'ssh2://',
                'zip://',
                'zlib://',
            ],

            'auto_block' => [
                'attempts' => 3,
                'frequency' => 5 * 60, // 5 minutes
                'period' => 30 * 60, // 30 minutes
            ],
        ],

        'referrer' => [
            'enabled' => env('FIREWALL_MIDDLEWARE_REFERRER_ENABLED', env('FIREWALL_ENABLED', true)),

            'methods' => ['all'],

            'routes' => [
                'only' => [], // i.e. 'contact'
                'except' => [], // i.e. 'admin/*'
            ],

            'blocked' => [], // i.e. 'spam.com' for the domain and its subdomains, or a full URL

            'auto_block' => [
                'attempts' => 3,
                'frequency' => 5 * 60, // 5 minutes
                'period' => 30 * 60, // 30 minutes
            ],
        ],

        'rfi' => [
            'enabled' => env('FIREWALL_MIDDLEWARE_RFI_ENABLED', env('FIREWALL_ENABLED', true)),

            'methods' => ['get', 'post', 'delete'],

            'routes' => [
                'only' => [], // i.e. 'contact'
                'except' => [], // i.e. 'admin/*'
            ],

            'inputs' => [
                'only' => [], // i.e. 'first_name', 'user.bio', 'items.*.name' or 'user' for all its fields
                'except' => [], // i.e. 'password'
                'keys' => true, // field names too, i.e. ?<script>=1
            ],

            // Off: referrers and many cookies are URLs
            // Headers to check on every method, i.e. 'user-agent', 'referer', and whether to check the cookies
            'headers' => [],
            'cookies' => false,

            'patterns' => [
                '#(http|ftp){1,1}(s){0,1}://.*#i',
            ],

            // Remote URLs to allow besides the ones of this site, i.e. 'https://akaunting.com'
            'exceptions' => [],

            // false: block only URLs shaped like an inclusion payload, i.e. an IP host or a trailing "?"
            // true: block every remote URL
            'strict' => false,

            'auto_block' => [
                'attempts' => 3,
                'frequency' => 5 * 60, // 5 minutes
                'period' => 30 * 60, // 30 minutes
            ],
        ],

        'session' => [
            'enabled' => env('FIREWALL_MIDDLEWARE_SESSION_ENABLED', env('FIREWALL_ENABLED', true)),

            'methods' => ['get', 'post', 'delete'],

            'routes' => [
                'only' => [], // i.e. 'contact'
                'except' => [], // i.e. 'admin/*'
            ],

            'inputs' => [
                'only' => [], // i.e. 'first_name', 'user.bio', 'items.*.name' or 'user' for all its fields
                'except' => [], // i.e. 'password'
                'keys' => true, // field names too, i.e. ?<script>=1
            ],

            'patterns' => [
                '@[\|:]O:\d{1,}:"[\w_][\w\d_]{0,}":\d{1,}:{@i',
                '@[\|:]a:\d{1,}:{@i',
            ],

            'auto_block' => [
                'attempts' => 3,
                'frequency' => 5 * 60, // 5 minutes
                'period' => 30 * 60, // 30 minutes
            ],
        ],

        'sqli' => [
            'enabled' => env('FIREWALL_MIDDLEWARE_SQLI_ENABLED', env('FIREWALL_ENABLED', true)),

            'methods' => ['get', 'delete'],

            'routes' => [
                'only' => [], // i.e. 'contact'
                'except' => [], // i.e. 'admin/*'
            ],

            'inputs' => [
                'only' => [], // i.e. 'first_name', 'user.bio', 'items.*.name' or 'user' for all its fields
                'except' => [], // i.e. 'password'
                'keys' => false, // field names such as "search-from-date" match the broad patterns
            ],

            // Off: the patterns match words like 'select' and 'union' in ordinary cookies
            // Headers to check on every method, i.e. 'user-agent', 'referer', and whether to check the cookies
            'headers' => [],
            'cookies' => false,

            'patterns' => [
                '#[\d\W](union select|union join|union distinct)[\d\W]#is',
                '#[\d\W](union|union select|insert|from|where|concat|into|cast|truncate|select|delete|having)[\d\W]#is',
            ],

            'auto_block' => [
                'attempts' => 3,
                'frequency' => 5 * 60, // 5 minutes
                'period' => 30 * 60, // 30 minutes
            ],
        ],

        'swear' => [
            'enabled' => env('FIREWALL_MIDDLEWARE_SWEAR_ENABLED', env('FIREWALL_ENABLED', true)),

            'methods' => ['post', 'put', 'patch'],

            'routes' => [
                'only' => [], // i.e. 'contact'
                'except' => [], // i.e. 'admin/*'
            ],

            'inputs' => [
                'only' => [], // i.e. 'first_name', 'user.bio', 'items.*.name' or 'user' for all its fields
                'except' => [], // i.e. 'password'
                'keys' => true, // field names too, i.e. ?<script>=1
            ],

            'words' => [],

            'auto_block' => [
                'attempts' => 3,
                'frequency' => 5 * 60, // 5 minutes
                'period' => 30 * 60, // 30 minutes
            ],
        ],

        'url' => [
            'enabled' => env('FIREWALL_MIDDLEWARE_URL_ENABLED', env('FIREWALL_ENABLED', true)),

            'methods' => ['all'],

            'inspections' => [], // i.e. 'admin'

            'auto_block' => [
                'attempts' => 5,
                'frequency' => 1 * 60, // 1 minute
                'period' => 30 * 60, // 30 minutes
            ],
        ],

        'whitelist' => [
            'enabled' => env('FIREWALL_MIDDLEWARE_WHITELIST_ENABLED', env('FIREWALL_ENABLED', true)),

            'methods' => ['all'],

            'routes' => [
                'only' => [], // i.e. 'contact'
                'except' => [], // i.e. 'admin/*'
            ],
        ],

        'xss' => [
            'enabled' => env('FIREWALL_MIDDLEWARE_XSS_ENABLED', env('FIREWALL_ENABLED', true)),

            'methods' => ['post', 'put', 'patch'],

            'routes' => [
                'only' => [], // i.e. 'contact'
                'except' => [], // i.e. 'admin/*'
            ],

            'inputs' => [
                'only' => [], // i.e. 'first_name', 'user.bio', 'items.*.name' or 'user' for all its fields
                'except' => [], // i.e. 'password'
                'keys' => true, // field names too, i.e. ?<script>=1
            ],

            // Headers to check on every method, i.e. 'user-agent', 'referer', and whether to check the cookies
            'headers' => ['user-agent', 'referer'],
            'cookies' => true,

            // Also match the values decoded, i.e. java&#115;cript:
            'normalize' => true,

            'patterns' => [
                // Evil starting attributes
                '#(<[^>]+[\x00-\x20\"\'\/])(form|formaction|on\w*|style|xmlns|xlink:href)[^>]*>?#iUu',

                // javascript:, livescript:, vbscript:, mocha: protocols
                '!\b((java|live|vb)script|mocha|feed|data):(\w)*!iUu',
                '#-moz-binding[\x00-\x20]*:#u',

                // Unneeded tags
                '#</*(applet|meta|xml|blink|link|style|script|embed|object|iframe|frame|frameset|ilayer|layer|bgsound|title|base|img)[^>]*>?#i'
            ],

            'auto_block' => [
                'attempts' => 3,
                'frequency' => 5 * 60, // 5 minutes
                'period' => 30 * 60, // 30 minutes
            ],
        ],

    ],

];
