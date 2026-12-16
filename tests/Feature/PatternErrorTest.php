<?php

namespace Akaunting\Firewall\Tests\Feature;

use Akaunting\Firewall\Middleware\Xss;
use Akaunting\Firewall\Tests\TestCase;

class PatternErrorTest extends TestCase
{
    public function testInvalidUtf8DoesNotHideEventHandler()
    {
        $this->app->request->query->set('foo', "<svg/onload=alert(1)>\xff");

        $this->assertEquals(403, $this->runMiddleware(Xss::class));
    }

    public function testInvalidUtf8DoesNotHideJavascriptUri()
    {
        $this->app->request->query->set('foo', "<a href=javascript:alert(1)>x</a>\xff");

        $this->assertEquals(403, $this->runMiddleware(Xss::class));
    }

    public function testInvalidUtf8AloneIsAllowed()
    {
        $this->app->request->query->set('foo', "caf\xe9");

        $this->assertEquals('next', $this->runMiddleware(Xss::class));
    }

    public function testEngineErrorBlocks()
    {
        $middleware = new Xss();
        $patterns = config('firewall.middleware.xss.patterns');
        $value = str_repeat('<a', 500) . ' harmless text';

        $matched = fn () => max(array_map(fn ($pattern) => $middleware->pregMatch($pattern, $value), $patterns));

        $this->assertSame(0, $matched());

        $backtrack = ini_get('pcre.backtrack_limit');
        $jit = ini_get('pcre.jit');

        // Only around the match itself, the framework needs regexes too
        ini_set('pcre.jit', '0');
        ini_set('pcre.backtrack_limit', '10');

        try {
            $result = $matched();
        } finally {
            ini_set('pcre.backtrack_limit', $backtrack);
            ini_set('pcre.jit', $jit);
        }

        $this->assertSame(1, $result);
    }

    public function testNumericValuesAreChecked()
    {
        $request = $this->makeRequest('/', 'POST', [], ['CONTENT_TYPE' => 'application/json']);
        $request->setJson(new \Symfony\Component\HttpFoundation\InputBag(['count' => 5, 'flag' => true, 'foo' => '<script>x</script>']));

        $this->assertEquals(403, $this->runMiddleware(Xss::class, $request));
    }
}
