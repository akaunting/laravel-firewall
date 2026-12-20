<?php

namespace Akaunting\Firewall\Tests\Feature;

use Akaunting\Firewall\Middleware\Xss;
use Akaunting\Firewall\Tests\TestCase;

class XssTest extends TestCase
{
    public function testShouldAllow()
    {
        $this->assertEquals('next', (new Xss())->handle($this->app->request, $this->getNextClosure()));
    }

    public function testShouldBlock()
    {
        $this->app->request->query->set('foo', '<script>alert(123)</script>');

        $this->assertEquals('403', (new Xss())->handle($this->app->request, $this->getNextClosure())->getStatusCode());
    }

    public static function encodedPayloads(): array
    {
        return [
            'decimal entity' => ['<a href="java&#115;cript:alert(1)">x</a>'],
            'hex entity' => ['<a href="java&#x73;cript:alert(1)">x</a>'],
            'double encoded entity' => ['<a href="java&amp;#115;cript:alert(1)">x</a>'],
            'percent' => ['<a href="java%73cript:alert(1)">x</a>'],
            'unicode escape' => ['<a href="\u006aavascript:alert(1)">x</a>'],
            'tab in scheme' => ["<a href=\"java\tscript:alert(1)\">x</a>"],
            'zero width space in scheme' => ["<a href=\"java\u{200B}script:alert(1)\">x</a>"],
            'encoded tag' => ['&lt;script&gt;alert(1)&lt;/script&gt;'],
            'tab before handler' => ["<div\tonclick=alert(1)>x</div>"],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('encodedPayloads')]
    public function testShouldBlockEncoded(string $value)
    {
        $this->app->request->query->set('foo', $value);

        $this->assertEquals(403, $this->runMiddleware(Xss::class));
    }

    public static function ordinaryText(): array
    {
        return [
            'ampersand' => ['Smith & Co'],
            'comparison' => ['A < B and B > C'],
            'percent' => ['50% off, 100%25 sure'],
            'prose' => ['Pay with java script: no thanks'],
            'encoded bold' => ['&lt;b&gt;bold&lt;/b&gt;'],
            'braces' => ['Braces {{ name }}'],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('ordinaryText')]
    public function testShouldAllowOrdinaryText(string $value)
    {
        $this->app->request->query->set('foo', $value);

        $this->assertEquals('next', $this->runMiddleware(Xss::class));
    }

    public function testNormalizeCanBeTurnedOff()
    {
        config(['firewall.middleware.xss.normalize' => false]);

        $this->app->request->query->set('foo', '<a href="java&#115;cript:alert(1)">x</a>');

        $this->assertEquals('next', $this->runMiddleware(Xss::class));
    }

    public function testWordsEndingInAProtocolNamePass()
    {
        $this->makeRequest('/', 'POST', ['note' => 'Export the metadata: name, date and total']);

        $this->assertEquals('next', $this->runMiddleware(Xss::class));

        $this->makeRequest('/', 'POST', ['link' => '<a href=javascript:alert(1)>x</a>']);

        $this->assertEquals(403, $this->runMiddleware(Xss::class));
    }
}
