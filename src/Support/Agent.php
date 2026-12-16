<?php

namespace Akaunting\Firewall\Support;

use Detection\MobileDetect;
use Illuminate\Http\Request;
use Jaybizzle\CrawlerDetect\CrawlerDetect;

/**
 * User agent parser used by the Agent and Bot middleware.
 *
 * Keeps the names and results of jenssegers/agent (MIT, Jens Segers), which is
 * no longer maintained, on top of mobiledetect/mobiledetectlib 4 and
 * jaybizzle/crawler-detect. Unlike jenssegers/agent it reads the request it is
 * given instead of $_SERVER.
 */
class Agent
{
    protected static array $desktopDevices = [
        'Macintosh' => 'Macintosh',
    ];

    protected static array $additionalOperatingSystems = [
        'Windows' => 'Windows',
        'Windows NT' => 'Windows NT',
        'OS X' => 'Mac OS X',
        'Debian' => 'Debian',
        'Ubuntu' => 'Ubuntu',
        'Macintosh' => 'PPC',
        'OpenBSD' => 'OpenBSD',
        'Linux' => 'Linux',
        'ChromeOS' => 'CrOS',
    ];

    protected static array $additionalBrowsers = [
        'Opera Mini' => 'Opera Mini',
        'Opera' => 'Opera|OPR',
        'Edge' => 'Edge|Edg',
        'Coc Coc' => 'coc_coc_browser',
        'UCBrowser' => 'UCBrowser',
        'Vivaldi' => 'Vivaldi',
        'Chrome' => 'Chrome',
        'Firefox' => 'Firefox',
        'Safari' => 'Safari',
        'IE' => 'MSIE|IEMobile|MSIEMobile|Trident/[.0-9]+',
        'Netscape' => 'Netscape',
        'Mozilla' => 'Mozilla',
    ];

    /**
     * The utility rules of mobiledetect 2.x, which version 4 dropped.
     */
    protected static array $utilities = [
        'Bot' => 'Googlebot|facebookexternalhit|Google-AMPHTML|s~amp-validator|AdsBot-Google|Google Keyword Suggestion|Facebot|YandexBot|YandexMobileBot|bingbot|ia_archiver|AhrefsBot|Ezooms|GSLFbot|WBSearchBot|Twitterbot|TweetmemeBot|Twikle|PaperLiBot|Wotbox|UnwindFetchor|Exabot|MJ12bot|YandexImages|TurnitinBot|Pingdom|contentkingapp|AspiegelBot|Semrush|DotBot|PetalBot|MetadataScraper',
        'MobileBot' => 'Googlebot-Mobile|AdsBot-Google-Mobile|YahooSeeker/M1A1-R2D2',
        'DesktopMode' => 'WPDesktop',
        'TV' => 'SonyDTV|HbbTV',
        'WebKit' => '(webkit)[ /]([\w.]+)',
        'Console' => '\b(Nintendo|Nintendo WiiU|Nintendo 3DS|Nintendo Switch|PLAYSTATION|Xbox)\b',
        'Watch' => 'SM-V700',
    ];

    protected static ?CrawlerDetect $crawlerDetect = null;

    protected string $userAgent;

    protected array $headers;

    protected ?MobileDetect $mobileDetect = null;

    /**
     * @param  array  $headers  Server style headers, i.e. ['HTTP_ACCEPT' => '...']
     */
    public function __construct(?string $userAgent = null, array $headers = [])
    {
        $this->userAgent = (string) $userAgent;
        $this->headers = $headers;
    }

    public static function fromRequest(Request $request): static
    {
        $headers = array_filter(
            $request->server->all(),
            fn ($value, $key) => str_starts_with((string) $key, 'HTTP_') && is_string($value),
            ARRAY_FILTER_USE_BOTH
        );

        return new static($request->userAgent(), $headers);
    }

    public function getUserAgent(): string
    {
        return $this->userAgent;
    }

    public function browser(): string|false
    {
        return $this->findRule(static::mergeRules(static::$additionalBrowsers, MobileDetect::getBrowsers()));
    }

    public function platform(): string|false
    {
        return $this->findRule(static::mergeRules(MobileDetect::getOperatingSystems(), static::$additionalOperatingSystems));
    }

    public function device(): string|false
    {
        return $this->findRule(static::mergeRules(
            static::$desktopDevices,
            MobileDetect::getPhoneDevices(),
            MobileDetect::getTabletDevices(),
            static::$utilities
        ));
    }

    public function isMobile(): bool
    {
        return $this->getMobileDetect()->isMobile();
    }

    public function isTablet(): bool
    {
        return $this->getMobileDetect()->isTablet();
    }

    public function isPhone(): bool
    {
        return $this->isMobile() && ! $this->isTablet();
    }

    public function isDesktop(): bool
    {
        return ! $this->isMobile() && ! $this->isTablet() && ! $this->isRobot();
    }

    public function isRobot(): bool
    {
        if ($this->userAgent === '') {
            return false;
        }

        return $this->getCrawlerDetect()->isCrawler($this->userAgent);
    }

    public function robot(): string|false
    {
        if (! $this->isRobot()) {
            return false;
        }

        return ucfirst((string) $this->getCrawlerDetect()->getMatches());
    }

    /**
     * Whether the user agent matches a named rule, i.e. 'Windows', 'Chrome',
     * 'iPhone' or 'WebKit'. Names are case insensitive, unknown names are false.
     */
    public function is(string $name): bool
    {
        if ($this->userAgent === '') {
            return false;
        }

        $rules = array_change_key_case(static::getExtendedRules());
        $regex = $rules[strtolower($name)] ?? null;

        if (empty($regex)) {
            return false;
        }

        return $this->match(is_array($regex) ? implode('|', $regex) : $regex);
    }

    public static function getExtendedRules(): array
    {
        static $rules;

        return $rules ??= static::mergeRules(
            static::$desktopDevices,
            MobileDetect::getPhoneDevices(),
            MobileDetect::getTabletDevices(),
            MobileDetect::getOperatingSystems(),
            static::$additionalOperatingSystems,
            MobileDetect::getBrowsers(),
            static::$additionalBrowsers,
            static::$utilities
        );
    }

    protected function findRule(array $rules): string|false
    {
        if ($this->userAgent === '') {
            return false;
        }

        foreach ($rules as $key => $regex) {
            if (empty($regex)) {
                continue;
            }

            if ($this->match(is_array($regex) ? implode('|', $regex) : $regex)) {
                return $key;
            }
        }

        return false;
    }

    protected function match(string $regex): bool
    {
        return (bool) preg_match('#' . $regex . '#is', $this->userAgent);
    }

    protected function getMobileDetect(): MobileDetect
    {
        if ($this->mobileDetect) {
            return $this->mobileDetect;
        }

        $this->mobileDetect = new MobileDetect(null, ['autoInitOfHttpHeaders' => false]);
        $this->mobileDetect->setHttpHeaders($this->headers);
        $this->mobileDetect->setUserAgent($this->userAgent);

        return $this->mobileDetect;
    }

    protected function getCrawlerDetect(): CrawlerDetect
    {
        return static::$crawlerDetect ??= new CrawlerDetect();
    }

    protected static function mergeRules(array ...$all): array
    {
        $merged = [];

        foreach ($all as $rules) {
            foreach ($rules as $key => $value) {
                if (empty($merged[$key])) {
                    $merged[$key] = $value;
                } elseif (is_array($merged[$key])) {
                    $merged[$key][] = $value;
                } else {
                    $merged[$key] .= '|' . $value;
                }
            }
        }

        return $merged;
    }
}
