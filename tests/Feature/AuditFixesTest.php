<?php

namespace Akaunting\Firewall\Tests\Feature;

use Akaunting\Firewall\Middleware\Lfi;
use Akaunting\Firewall\Middleware\Referrer;
use Akaunting\Firewall\Middleware\Swear;
use Akaunting\Firewall\Middleware\Whitelist;
use Akaunting\Firewall\Tests\TestCase;

class AuditFixesTest extends TestCase
{
    public function testWhitelistIgnoresSpacesAndEmptyEntries()
    {
        config(['firewall.whitelist' => ['10.0.0.1', ' 203.0.113.9 ', '']]);

        $request = $this->makeRequest('/', 'GET', [], ['REMOTE_ADDR' => '203.0.113.9']);

        $this->assertEquals('next', $this->runMiddleware(Whitelist::class, $request));

        $request = $this->makeRequest('/', 'GET', [], ['REMOTE_ADDR' => '198.51.100.1']);

        $this->assertEquals(403, $this->runMiddleware(Whitelist::class, $request));
    }

    public function testSwearWordsAreMatchedLiterally()
    {
        config(['firewall.middleware.swear.words' => ['c#', 'a.b']]);

        $this->makeRequest('/', 'POST', ['bio' => 'I write c# code']);
        $this->assertEquals(403, $this->runMiddleware(Swear::class));

        // An unquoted dot would match any character
        $this->makeRequest('/', 'POST', ['bio' => 'axb']);
        $this->assertEquals('next', $this->runMiddleware(Swear::class));

        $this->makeRequest('/', 'POST', ['bio' => 'hello there']);
        $this->assertEquals('next', $this->runMiddleware(Swear::class));
    }

    public function testReferrerMatchesTheDomainOfTheReferrer()
    {
        config(['firewall.middleware.referrer.blocked' => ['spam.example']]);

        foreach (['https://spam.example/page?x=1', 'http://www.spam.example/', 'https://SPAM.example'] as $referrer) {
            $this->makeRequest('/', 'GET', [], ['HTTP_REFERER' => $referrer]);
            $this->assertEquals(403, $this->runMiddleware(Referrer::class), $referrer);
        }

        foreach (['https://notspam.example/', 'https://spam.example.org/', 'https://example.com/?ref=spam.example'] as $referrer) {
            $this->makeRequest('/', 'GET', [], ['HTTP_REFERER' => $referrer]);
            $this->assertEquals('next', $this->runMiddleware(Referrer::class), $referrer);
        }
    }

    public function testReferrerStillMatchesFullUrls()
    {
        config(['firewall.middleware.referrer.blocked' => ['https://bad.example/landing']]);

        $this->makeRequest('/', 'GET', [], ['HTTP_REFERER' => 'https://bad.example/landing']);
        $this->assertEquals(403, $this->runMiddleware(Referrer::class));

        $this->makeRequest('/', 'GET', [], ['HTTP_REFERER' => 'https://bad.example/other']);
        $this->assertEquals('next', $this->runMiddleware(Referrer::class));
    }

    public function testLfiCatchesWindowsTraversalAndKnownFiles()
    {
        foreach (['..\\..\\windows\\win.ini', '/etc/passwd', '/proc/self/environ', 'C:\\boot.ini'] as $value) {
            $this->makeRequest('/', 'GET', ['file' => $value]);
            $this->assertEquals(403, $this->runMiddleware(Lfi::class), $value);
        }

        foreach (['invoice.pdf', 'Price is $5.\\ per unit', 'reports/2026/q4.pdf', 'C:\\Users\\me\\notes.txt'] as $value) {
            $this->makeRequest('/', 'GET', ['file' => $value]);
            $this->assertEquals('next', $this->runMiddleware(Lfi::class), $value);
        }
    }
}
