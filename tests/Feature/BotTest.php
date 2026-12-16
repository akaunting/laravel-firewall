<?php

namespace Akaunting\Firewall\Tests\Feature;

use Akaunting\Firewall\Middleware\Bot;
use Akaunting\Firewall\Tests\TestCase;
use Akaunting\Firewall\Tests\Unit\AgentParserTest as UA;

class BotTest extends TestCase
{
    protected function handle(string $userAgent)
    {
        $this->app->request->headers->set('User-Agent', $userAgent);

        $response = (new Bot())->handle($this->app->request, $this->getNextClosure());

        return ($response === 'next') ? $response : $response->getStatusCode();
    }

    public function testShouldAllowBrowsers()
    {
        config(['firewall.middleware.bot.crawlers.block' => ['Googlebot']]);

        $this->assertEquals('next', $this->handle(UA::CHROME_WINDOWS));
    }

    public function testShouldBlockListedCrawler()
    {
        config(['firewall.middleware.bot.crawlers.block' => ['Googlebot']]);

        $this->assertEquals(403, $this->handle(UA::GOOGLEBOT));
    }

    public function testShouldAllowOnlyListedCrawlers()
    {
        config(['firewall.middleware.bot.crawlers.allow' => ['Googlebot']]);

        $this->assertEquals('next', $this->handle(UA::GOOGLEBOT));
        $this->assertEquals(403, $this->handle('Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)'));
    }
}
