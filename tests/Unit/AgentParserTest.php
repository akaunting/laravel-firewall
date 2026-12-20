<?php

namespace Akaunting\Firewall\Tests\Unit;

use Akaunting\Firewall\Support\Agent;
use Illuminate\Http\Request;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

class AgentParserTest extends TestCase
{
    public const CHROME_WINDOWS = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';
    public const EDGE_WINDOWS = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0';
    public const SAFARI_MAC = 'Mozilla/5.0 (Macintosh; Intel Mac OS X 14_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15';
    public const FIREFOX_UBUNTU = 'Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0';
    public const SAFARI_IPHONE = 'Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1';
    public const SAFARI_IPAD = 'Mozilla/5.0 (iPad; CPU OS 17_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Mobile/15E148 Safari/604.1';
    public const CHROME_ANDROID = 'Mozilla/5.0 (Linux; Android 14; SM-S918B) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36';
    public const IE_11 = 'Mozilla/5.0 (Windows NT 6.1; Trident/7.0; rv:11.0) like Gecko';
    public const GOOGLEBOT = 'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)';

    /**
     * Expected values are the ones jenssegers/agent 2.6.4 returns for the same user agents.
     */
    public static function userAgents(): array
    {
        return [
            'chrome windows' => [self::CHROME_WINDOWS, 'Chrome', 'Windows', 'desktop'],
            'edge windows' => [self::EDGE_WINDOWS, 'Edge', 'Windows', 'desktop'],
            'safari mac' => [self::SAFARI_MAC, 'Safari', 'OS X', 'desktop'],
            'firefox ubuntu' => [self::FIREFOX_UBUNTU, 'Firefox', 'Ubuntu', 'desktop'],
            'safari iphone' => [self::SAFARI_IPHONE, 'Safari', 'iOS', 'phone'],
            'safari ipad' => [self::SAFARI_IPAD, 'Safari', 'iOS', 'tablet'],
            'chrome android' => [self::CHROME_ANDROID, 'Chrome', 'AndroidOS', 'phone'],
            'ie 11' => [self::IE_11, 'IE', 'Windows', 'desktop'],
            'googlebot' => [self::GOOGLEBOT, 'Mozilla', false, 'robot'],
        ];
    }

    #[DataProvider('userAgents')]
    public function testParsesUserAgent(string $ua, string|false $browser, string|false $platform, string $type)
    {
        $agent = new Agent($ua);

        $this->assertSame($browser, $agent->browser());
        $this->assertSame($platform, $agent->platform());
        $this->assertSame($type === 'desktop', $agent->isDesktop());
        $this->assertSame($type === 'phone', $agent->isPhone());
        $this->assertSame($type === 'tablet', $agent->isTablet());
        $this->assertSame($type === 'robot', $agent->isRobot());
    }

    public function testRobotName()
    {
        $this->assertSame('Googlebot', (new Agent(self::GOOGLEBOT))->robot());
        $this->assertFalse((new Agent(self::CHROME_WINDOWS))->robot());
    }

    public function testIsMatchesNamedRulesCaseInsensitively()
    {
        $agent = new Agent(self::SAFARI_IPHONE);

        $this->assertTrue($agent->is('iPhone'));
        $this->assertTrue($agent->is('iphone'));
        $this->assertTrue($agent->is('WebKit'));
        $this->assertFalse($agent->is('Windows'));
        $this->assertFalse($agent->is('NoSuchRule'));
    }

    public function testEmptyUserAgentMatchesNothing()
    {
        $agent = new Agent('');

        $this->assertSame('', $agent->getUserAgent());
        $this->assertFalse($agent->browser());
        $this->assertFalse($agent->platform());
        $this->assertFalse($agent->isRobot());
        $this->assertFalse($agent->isMobile());
        $this->assertFalse($agent->is('Windows'));
    }

    public function testReadsTheGivenRequestNotServerGlobals()
    {
        $_SERVER['HTTP_USER_AGENT'] = self::GOOGLEBOT;

        $request = Request::create('/', 'GET', [], [], [], ['HTTP_USER_AGENT' => self::SAFARI_IPHONE]);
        $agent = Agent::fromRequest($request);

        unset($_SERVER['HTTP_USER_AGENT']);

        $this->assertSame(self::SAFARI_IPHONE, $agent->getUserAgent());
        $this->assertTrue($agent->isMobile());
        $this->assertFalse($agent->isRobot());
    }
}
