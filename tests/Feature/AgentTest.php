<?php

namespace Akaunting\Firewall\Tests\Feature;

use Akaunting\Firewall\Middleware\Agent;
use Akaunting\Firewall\Tests\TestCase;
use Akaunting\Firewall\Tests\Unit\AgentParserTest as UA;

class AgentTest extends TestCase
{
    protected function handle(string $userAgent)
    {
        $this->app->request->headers->set('User-Agent', $userAgent);

        $response = (new Agent())->handle($this->app->request, $this->getNextClosure());

        return ($response === 'next') ? $response : $response->getStatusCode();
    }

    public function testShouldAllow()
    {
        $this->assertEquals('next', $this->handle(UA::CHROME_WINDOWS));
    }

    public function testShouldBlockEmptyUserAgent()
    {
        $this->assertEquals(403, $this->handle(''));
    }

    public function testShouldBlockMaliciousUserAgent()
    {
        $this->assertEquals(403, $this->handle('<?php system("id"); ?>'));
    }

    public function testShouldBlockBrowser()
    {
        config(['firewall.middleware.agent.browsers.block' => ['Firefox']]);

        $this->assertEquals('next', $this->handle(UA::CHROME_WINDOWS));
        $this->assertEquals(403, $this->handle(UA::FIREFOX_UBUNTU));
    }

    public function testShouldAllowOnlyListedPlatforms()
    {
        config(['firewall.middleware.agent.platforms.allow' => ['Windows']]);

        $this->assertEquals('next', $this->handle(UA::CHROME_WINDOWS));
        $this->assertEquals(403, $this->handle(UA::SAFARI_MAC));
    }

    public function testShouldBlockDevice()
    {
        config(['firewall.middleware.agent.devices.block' => ['Tablet']]);

        $this->assertEquals('next', $this->handle(UA::SAFARI_IPHONE));
        $this->assertEquals(403, $this->handle(UA::SAFARI_IPAD));
    }

    public function testShouldBlockProperty()
    {
        config(['firewall.middleware.agent.properties.block' => ['AndroidOS']]);

        $this->assertEquals('next', $this->handle(UA::SAFARI_IPHONE));
        $this->assertEquals(403, $this->handle(UA::CHROME_ANDROID));
    }
}
