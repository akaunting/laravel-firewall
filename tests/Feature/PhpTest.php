<?php

namespace Akaunting\Firewall\Tests\Feature;

use Akaunting\Firewall\Middleware\Php;
use Akaunting\Firewall\Tests\TestCase;

class PhpTest extends TestCase
{
    public function testShouldAllow()
    {
        $this->app->request->query->set('foo', 'Notes about php:// wrappers');

        $this->assertEquals('next', $this->runMiddleware(Php::class));
    }

    public function testShouldBlock()
    {
        $this->app->request->query->set('foo', 'php://filter/convert.base64-encode/resource=index.php');

        $this->assertEquals(403, $this->runMiddleware(Php::class));
    }

    public function testShouldBlockWithLeadingWhitespace()
    {
        $this->app->request->query->set('foo', " \t\nphp://filter/resource=index.php");

        $this->assertEquals(403, $this->runMiddleware(Php::class));
    }

    public function testShouldBlockFileAndCompressionWrappers()
    {
        foreach (['file:///etc/passwd', 'compress.zlib:///etc/passwd', 'compress.bzip2:///etc/passwd'] as $value) {
            $this->app->request->query->set('foo', $value);

            $this->assertEquals(403, $this->runMiddleware(Php::class), $value);
        }
    }

    public function testShouldBlockNested()
    {
        $this->app->request->query->set('foo', ['bar' => ['baz' => 'phar://upload.jpg']]);

        $this->assertEquals(403, $this->runMiddleware(Php::class));
    }
}
