<?php

namespace Akaunting\Firewall\Tests\Unit;

use Akaunting\Firewall\Support\Normalizer;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

class NormalizerTest extends TestCase
{
    public static function values(): array
    {
        return [
            'plain' => ['Smith & Co', 'Smith & Co'],
            'named entity' => ['&lt;b&gt;', '<b>'],
            'decimal entity' => ['java&#115;cript:', 'javascript:'],
            'hex entity' => ['java&#x73;cript:', 'javascript:'],
            'entity without semicolon' => ['java&#115cript:', 'javascript:'],
            'double encoded entity' => ['java&amp;#115;cript:', 'javascript:'],
            'percent' => ['java%73cript:', 'javascript:'],
            'double percent' => ['..%252f', '../'],
            'unicode escape' => ['\u006aavascript:', 'javascript:'],
            'unicode escape before hex letter' => ['\u006aa', 'ja'],
            'braced null escape' => ['a\u{0}b', 'a\u{0}b'],
            'braced unicode escape' => ['\u{6a}avascript:', 'javascript:'],
            'hex escape' => ['\x6aavascript:', 'javascript:'],
            'tab' => ["java\tscript:", 'javascript:'],
            'newline' => ["java\nscript:", 'javascript:'],
            'null byte' => ["java\0script:", 'javascript:'],
            'zero width space' => ["java\u{200B}script:", 'javascript:'],
            'soft hyphen' => ["java\u{00AD}script:", 'javascript:'],
            'space is kept' => ['java script:', 'java script:'],
            'out of range codepoint' => ['&#1114112;', '&#1114112;'],
            'invalid utf8' => ["caf\xe9 &lt;b&gt;", 'caf? <b>'],
        ];
    }

    #[DataProvider('values')]
    public function testNormalize(string $value, string $expected)
    {
        $this->assertSame($expected, (new Normalizer())->normalize($value));
    }

    public function testRoundsAreBounded()
    {
        $value = 'java&amp;amp;amp;amp;#115;cript:';

        $this->assertNotSame('javascript:', (new Normalizer(2))->normalize($value));
        $this->assertSame('javascript:', (new Normalizer(6))->normalize($value));
    }
}
