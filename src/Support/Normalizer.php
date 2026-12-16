<?php

namespace Akaunting\Firewall\Support;

/**
 * Decodes a request value the way a browser would, so the patterns can stay
 * plain: java&#115;cript:, java%73cript: and java<TAB>script: all become
 * javascript:.
 *
 * Moved here from Akaunting core's App\Traits\Firewall.
 */
class Normalizer
{
    /**
     * @param  int  $rounds  How many times a value is decoded. Guards against layered encoding,
     *                       i.e. &amp;#106; needing two passes, while keeping the work bounded.
     */
    public function __construct(protected int $rounds = 3)
    {
    }

    public function normalize(string $value): string
    {
        $value = mb_scrub($value, 'UTF-8');

        $rounds = 0;

        do {
            $previous = $value;

            $value = $this->decode($value);
        } while (($value !== $previous) && (++$rounds < $this->rounds));

        return $this->stripInvisibleCharacters($value);
    }

    public function decode(string $value): string
    {
        // Named, decimal and hex HTML entities, i.e. &lt; &#106; &#x6A;
        $value = html_entity_decode($value, ENT_QUOTES | ENT_HTML5, 'UTF-8');

        // Entities browsers still accept without the closing semicolon, and the
        // ones an outer layer has just uncovered, i.e. &#106 and &#x6A
        $value = $this->replaceCodepoints('/&#(\d{1,7});?/', $value, fn ($match) => (int) $match[1]);
        $value = $this->replaceCodepoints('/&#x([0-9a-f]{1,6});?/i', $value, fn ($match) => hexdec($match[1]));

        // Javascript escapes, i.e. \u006a \u{6a} \x6a
        // Exactly four digits without braces, as in JavaScript: \u006aa is j followed by a
        $value = $this->replaceCodepoints('/\\\\u\{([0-9a-f]{1,6})\}|\\\\u([0-9a-f]{4})/i', $value, fn ($match) => hexdec(($match[1] !== '') ? $match[1] : ($match[2] ?? '0')));
        $value = $this->replaceCodepoints('/\\\\x([0-9a-f]{2})/i', $value, fn ($match) => hexdec($match[1]));

        // Percent encoding left after the framework decoded the request once, i.e. %6A
        $value = $this->replaceCodepoints('/%([0-9a-f]{2})/i', $value, fn ($match) => hexdec($match[1]));

        return $value;
    }

    /**
     * Drop the characters browsers strip from URLs, i.e. tab, newline, NUL and
     * the rest of the control range, plus zero width characters, so they cannot
     * be used to split a payload.
     *
     * The regular space is deliberately kept. Removing it would turn ordinary
     * prose such as "java script:" into a match.
     */
    public function stripInvisibleCharacters(string $value): string
    {
        $value = preg_replace('/[\x00-\x1F\x7F]/', '', $value) ?? $value;

        return preg_replace('/\x{00AD}|[\x{200B}-\x{200F}]|\x{2060}|\x{FEFF}/u', '', $value) ?? $value;
    }

    protected function replaceCodepoints(string $pattern, string $value, callable $codepoint): string
    {
        $replaced = preg_replace_callback($pattern, function ($match) use ($codepoint) {
            $code = $codepoint($match);

            if (($code < 1) || ($code > 0x10FFFF)) {
                return $match[0];
            }

            return mb_chr($code, 'UTF-8') ?: $match[0];
        }, $value);

        return $replaced ?? $value;
    }
}
