<?php

namespace Akaunting\Firewall\Tests\Feature;

use Akaunting\Firewall\Middleware\Rfi;
use Akaunting\Firewall\Tests\TestCase;
use Illuminate\Support\Facades\Http;
use PHPUnit\Framework\Attributes\DataProvider;

class RfiTest extends TestCase
{
    public const PAYLOAD = 'https://attacker.example.com/shell.txt?';

    protected function check(array $query, ?string $host = null): string|int
    {
        $request = $this->makeRequest(($host ? 'http://' . $host : '') . '/', 'GET', $query);

        return $this->runMiddleware(Rfi::class, $request);
    }

    public function testShouldAllow()
    {
        $this->assertEquals('next', (new Rfi())->handle($this->app->request, $this->getNextClosure()));
    }

    /**
     * Links people type into forms: a customer's website, a forum post, a document.
     */
    public static function ordinaryUrls(): array
    {
        return [
            'website' => ['https://example.com'],
            'website with path' => ['https://www.example.com/about-us/'],
            'script page with query' => ['https://forum.example.com/viewtopic.php?t=1&p=2'],
            'text file' => ['https://example.com/robots.txt'],
            'ftp share' => ['ftp://files.example.com/invoices/2026.pdf'],
            'sentence with link' => ['Our new site is https://example.com, see you there'],
            'version number in host' => ['https://v1.2.example.com/'],
        ];
    }

    #[DataProvider('ordinaryUrls')]
    public function testShouldAllowOrdinaryUrls(string $url)
    {
        $this->assertEquals('next', $this->check(['website' => $url, 'name' => 'Acme']));
    }

    /**
     * The shapes remote file inclusion payloads take, after OWASP CRS 931100 and 931120.
     */
    public static function suspiciousUrls(): array
    {
        return [
            'ipv4 host' => ['http://203.0.113.5/shell.txt'],
            'ipv4 host with port' => ['http://203.0.113.5:8080/x'],
            'ipv4 host with user info' => ['http://user@203.0.113.5/x'],
            'ipv6 host' => ['http://[2001:db8::1]/x'],
            'decimal ipv4 host' => ['http://3405803781/x'],
            'hex ipv4 host' => ['http://0xcb007105/x'],
            'dotted hex ipv4 host' => ['http://0xcb.0.0x71.5/x'],
            'trailing question mark' => ['https://attacker.example.com/shell.txt?'],
            'trailing question marks' => ['https://attacker.example.com/shell??'],
            'trailing null byte' => ["https://attacker.example.com/shell.txt\0"],
            'ftp trailing question mark' => ['ftp://attacker.example.com/shell.txt?'],
            'inside a longer value' => ['../../index.php?page=https://attacker.example.com/shell.txt?'],
            'upper case scheme' => ['HTTPS://203.0.113.5/x'],
        ];
    }

    #[DataProvider('suspiciousUrls')]
    public function testShouldBlockSuspiciousUrls(string $url)
    {
        $this->assertEquals(403, $this->check(['page' => $url]));
    }

    public function testShouldBlockWhenFollowedByHarmlessInput()
    {
        $this->assertEquals(403, $this->check(['foo' => self::PAYLOAD, 'zzz' => 'harmless']));
    }

    public function testShouldBlockNested()
    {
        $this->assertEquals(403, $this->check(['foo' => ['bar' => self::PAYLOAD]]));
    }

    public function testStrictBlocksEveryRemoteUrl()
    {
        config(['firewall.middleware.rfi.strict' => true]);

        $this->assertEquals(403, $this->check(['website' => 'https://example.com']));
    }

    public function testShouldAllowOwnDomain()
    {
        config(['firewall.middleware.rfi.strict' => true]);

        $this->assertEquals('next', $this->check(['foo' => 'https://akaunting.test/invoices/1?'], 'akaunting.test'));
    }

    public function testShouldAllowOwnIp()
    {
        $this->assertEquals('next', $this->check(['foo' => 'http://10.0.0.5/invoices/1'], '10.0.0.5'));
    }

    public function testShouldBlockLookAlikeOfOwnDomain()
    {
        config(['firewall.middleware.rfi.strict' => true]);

        $this->assertEquals(403, $this->check(['foo' => 'https://akaunting.test.attacker.example.com/evil.php'], 'akaunting.test'));
    }

    public function testShouldBlockOwnDomainAsUserInfo()
    {
        $this->assertEquals(403, $this->check(['foo' => 'https://akaunting.test@203.0.113.5/evil.php'], 'akaunting.test'));
    }

    public function testShouldAllowConfiguredException()
    {
        config(['firewall.middleware.rfi.strict' => true]);
        config(['firewall.middleware.rfi.exceptions' => ['https://akaunting.com']]);

        $this->assertEquals('next', $this->check(['foo' => 'https://akaunting.com/apps']));
        $this->assertEquals(403, $this->check(['foo' => 'https://akaunting.com.attacker.example.com/evil.php']));
    }

    public function testDoesNotFetchRemoteContent()
    {
        Http::fake();

        $this->check(['foo' => self::PAYLOAD]);
        $this->check(['foo' => 'https://example.com/page']);

        Http::assertNothingSent();
    }
}
