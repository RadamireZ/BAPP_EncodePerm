package com.encodeperm;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Registry of encoders used by {@link PermutationEngine}.
 *
 * <p>There are two kinds of encoder:
 * <ul>
 *   <li>{@link CharEncoder} - maps a single Unicode code point to a string. These are the
 *       building blocks of the permutation engine: a variant is produced by choosing one
 *       char-encoder per character.</li>
 *   <li>{@link StringEncoder} - maps the whole input string to a string (e.g. Base64), which
 *       cannot be expressed per character.</li>
 * </ul>
 */
public final class Encoders {

    private Encoders() {
    }

    /** Encodes a single Unicode code point to its textual representation. */
    public interface CharEncoder {
        String encode(int codePoint);
    }

    /** Encodes the whole input string in one pass. */
    public interface StringEncoder {
        String encode(String input);
    }

    /** A named encoder (either char-level or string-level). */
    public static final class Named<T> {
        public final String group;
        public final String id;
        public final String label;
        public final T encoder;

        Named(String group, String id, String label, T encoder) {
            this.group = group;
            this.id = id;
            this.label = label;
            this.encoder = encoder;
        }

        @Override
        public String toString() {
            return label;
        }
    }

    // ---- helpers -----------------------------------------------------------

    private static byte[] utf8(int cp) {
        return new String(Character.toChars(cp)).getBytes(StandardCharsets.UTF_8);
    }

    private static String raw(int cp) {
        return new String(Character.toChars(cp));
    }

    private static final Map<Character, String> HTML_NAMES = new LinkedHashMap<>();

    static {
        HTML_NAMES.put('<', "&lt;");
        HTML_NAMES.put('>', "&gt;");
        HTML_NAMES.put('&', "&amp;");
        HTML_NAMES.put('"', "&quot;");
        HTML_NAMES.put('\'', "&apos;");
        HTML_NAMES.put(' ', "&nbsp;");
        HTML_NAMES.put('/', "&sol;");
        HTML_NAMES.put('=', "&equals;");
        HTML_NAMES.put('(', "&lpar;");
        HTML_NAMES.put(')', "&rpar;");
        HTML_NAMES.put(':', "&colon;");
    }

    // ---- char-level encoders ----------------------------------------------

    private static final List<Named<CharEncoder>> CHAR_ENCODERS = new ArrayList<>();

    private static void charEnc(String id, String label, CharEncoder e) {
        CHAR_ENCODERS.add(new Named<>("single", id, label, e));
    }

    private static void charEnc(String group, String id, String label, CharEncoder e) {
        CHAR_ENCODERS.add(new Named<>(group, id, label, e));
    }

    static {
        charEnc("url_upper", "URL %XX (upper)", cp -> {
            StringBuilder sb = new StringBuilder();
            for (byte b : utf8(cp)) {
                sb.append('%').append(String.format("%02X", b & 0xFF));
            }
            return sb.toString();
        });

        charEnc("url_lower", "URL %xx (lower)", cp -> {
            StringBuilder sb = new StringBuilder();
            for (byte b : utf8(cp)) {
                sb.append('%').append(String.format("%02x", b & 0xFF));
            }
            return sb.toString();
        });

        charEnc("html_dec", "HTML dec &#N;", cp -> "&#" + cp + ";");

        charEnc("html_dec_nosemi", "HTML dec &#N (no ;)", cp -> "&#" + cp);

        charEnc("html_dec_pad", "HTML dec padded &#0000N;", cp -> String.format("&#%07d;", cp));

        charEnc("html_hex", "HTML hex &#xN;", cp -> "&#x" + Integer.toHexString(cp) + ";");

        charEnc("html_hex_upper", "HTML hex &#xN; (upper)",
                cp -> "&#x" + Integer.toHexString(cp).toUpperCase() + ";");

        charEnc("html_named", "HTML named (&lt; ...)", cp -> {
            if (cp <= 0xFFFF) {
                String n = HTML_NAMES.get((char) cp);
                if (n != null) {
                    return n;
                }
            }
            return "&#" + cp + ";"; // fallback for chars without a named entity
        });

        charEnc("unicode_u", "JS/JSON \\uXXXX", cp -> {
            StringBuilder sb = new StringBuilder();
            for (char c : Character.toChars(cp)) { // handles surrogate pairs
                sb.append(String.format("\\u%04x", (int) c));
            }
            return sb.toString();
        });

        charEnc("unicode_curly", "ES6 \\u{...}", cp -> String.format("\\u{%x}", cp));

        charEnc("js_hex", "JS \\xXX", cp -> {
            if (cp <= 0xFF) {
                return String.format("\\x%02x", cp);
            }
            StringBuilder sb = new StringBuilder();
            for (char c : Character.toChars(cp)) {
                sb.append(String.format("\\u%04x", (int) c));
            }
            return sb.toString();
        });

        charEnc("js_octal", "JS octal \\NNN", cp -> {
            if (cp <= 0xFF) {
                return "\\" + Integer.toOctalString(cp);
            }
            return raw(cp);
        });

        charEnc("css_hex", "CSS \\XX ", cp -> String.format("\\%x ", cp));

        charEnc("hex_0x", "Hex 0xNN", cp -> {
            StringBuilder sb = new StringBuilder();
            for (byte b : utf8(cp)) {
                sb.append("0x").append(String.format("%02x", b & 0xFF));
            }
            return sb.toString();
        });

        charEnc("html_hex_pad", "HTML hex padded &#x0000N;", cp -> String.format("&#x%07x;", cp));

        charEnc("html_dec_tab", "HTML dec &#N + TAB terminator", cp -> "&#" + cp + "\t");

        charEnc("html_dec_lf", "HTML dec &#N + newline terminator", cp -> "&#" + cp + "\n");

        charEnc("url_mixed", "URL %Xx (mixed case)", cp -> {
            StringBuilder sb = new StringBuilder();
            for (byte b : utf8(cp)) {
                String h = String.format("%02X", b & 0xFF);
                sb.append('%').append(Character.toUpperCase(h.charAt(0)))
                        .append(Character.toLowerCase(h.charAt(1)));
            }
            return sb.toString();
        });

        charEnc("html_hex_mixed", "HTML hex mixed case &#xN;", cp -> {
            String h = Integer.toHexString(cp);
            StringBuilder sb = new StringBuilder("&#x");
            for (int i = 0; i < h.length(); i++) {
                char c = h.charAt(i);
                sb.append(i % 2 == 0 ? Character.toUpperCase(c) : Character.toLowerCase(c));
            }
            return sb.append(';').toString();
        });

        charEnc("bare_dec", "Decimal code (bare)", cp -> Integer.toString(cp));

        charEnc("bare_hex", "Hex code (bare)", cp -> Integer.toHexString(cp));

        charEnc("raw", "Raw (unchanged)", Encoders::raw);
    }

    // ---- double-layer (stacked) encoders ----------------------------------
    // Apply one encoder, then re-encode its entire output with a second encoder.

    private static CharEncoder byId(String id) {
        for (Named<CharEncoder> n : CHAR_ENCODERS) {
            if (n.id.equals(id)) {
                return n.encoder;
            }
        }
        throw new IllegalStateException("unknown encoder: " + id);
    }

    /** first.encode(cp), then apply {@code second} to every character of that result. */
    private static CharEncoder compose(CharEncoder first, CharEncoder second) {
        return cp -> {
            String mid = first.encode(cp);
            StringBuilder sb = new StringBuilder();
            mid.codePoints().forEach(c -> sb.append(second.encode(c)));
            return sb.toString();
        };
    }

    static {
        CharEncoder url = byId("url_upper");
        charEnc("double", "html_dec_url", "HTML dec then URL", compose(byId("html_dec"), url));
        charEnc("double", "html_hex_url", "HTML hex then URL", compose(byId("html_hex"), url));
        charEnc("double", "unicode_url", "\\uXXXX then URL", compose(byId("unicode_u"), url));
        charEnc("double", "url_html_dec", "URL then HTML dec", compose(url, byId("html_dec")));
    }

    // ---- space substitutions ----------------------------------------------
    // Replace a space (U+0020) with a whitespace alternative; other characters are left unchanged.
    // Useful for filter/WAF bypass where a space is rejected but another separator is accepted.

    private static CharEncoder spaceTo(String replacement) {
        return cp -> cp == ' ' ? replacement : raw(cp);
    }

    static {
        charEnc("space", "space_tab", "Space -> %09 (tab)", spaceTo("%09"));
        charEnc("space", "space_lf", "Space -> %0A (line feed)", spaceTo("%0A"));
        charEnc("space", "space_ff", "Space -> %0C (form feed)", spaceTo("%0C"));
        charEnc("space", "space_cr", "Space -> %0D (carriage return)", spaceTo("%0D"));
        charEnc("space", "space_nbsp", "Space -> %A0 (non-breaking space)", spaceTo("%A0"));
        charEnc("space", "space_bs_t", "Space -> \\t", spaceTo("\\t"));
        charEnc("space", "space_bs_n", "Space -> \\n", spaceTo("\\n"));
        charEnc("space", "space_plus", "Space -> + (form-urlencoded)", spaceTo("+"));
        charEnc("space", "space_vtab", "Space -> %0B (vertical tab)", spaceTo("%0B"));
        charEnc("space", "space_null", "Space -> %00 (null byte)", spaceTo("%00"));
        charEnc("space", "space_nbsp_utf8", "Space -> %C2%A0 (UTF-8 NBSP)", spaceTo("%C2%A0"));
        charEnc("space", "space_ls", "Space -> %E2%80%A8 (line separator)", spaceTo("%E2%80%A8"));
        charEnc("space", "space_ps", "Space -> %E2%80%A9 (paragraph separator)", spaceTo("%E2%80%A9"));
        charEnc("space", "space_nel", "Space -> %C2%85 (NEL)", spaceTo("%C2%85"));
        charEnc("space", "space_fs", "Space -> %1C (file separator)", spaceTo("%1C"));
        charEnc("space", "space_gs", "Space -> %1D (group separator)", spaceTo("%1D"));
        charEnc("space", "space_rs", "Space -> %1E (record separator)", spaceTo("%1E"));
        charEnc("space", "space_us", "Space -> %1F (unit separator)", spaceTo("%1F"));
    }

    // ---- zero-width / combining insertion ---------------------------------
    // Append an invisible character after each marked character (signature breaking).

    private static CharEncoder append(String suffix) {
        return cp -> raw(cp) + suffix;
    }

    static {
        charEnc("insert", "zw_zwsp", "Append ZERO WIDTH SPACE (U+200B)", append("​"));
        charEnc("insert", "zw_zwnj", "Append ZERO WIDTH NON-JOINER (U+200C)", append("‌"));
        charEnc("insert", "zw_zwj", "Append ZERO WIDTH JOINER (U+200D)", append("‍"));
        charEnc("insert", "zw_bom", "Append ZERO WIDTH NO-BREAK SPACE (U+FEFF)", append("﻿"));
        charEnc("insert", "zw_comb", "Append COMBINING ACUTE (U+0301)", append("́"));
    }

    // ---- alternative / Unicode encoders -----------------------------------

    private static final Map<Character, String> HOMOGLYPH = new LinkedHashMap<>();

    static {
        // Symbols
        HOMOGLYPH.put('<', "‹"); // single left angle quote
        HOMOGLYPH.put('>', "›"); // single right angle quote
        HOMOGLYPH.put('/', "∕"); // division slash
        HOMOGLYPH.put('\\', "⧵"); // reverse solidus operator
        HOMOGLYPH.put('\'', "′"); // prime
        HOMOGLYPH.put('"', "″"); // double prime
        HOMOGLYPH.put(';', ";"); // Greek question mark
        HOMOGLYPH.put('.', "․"); // one dot leader
        HOMOGLYPH.put('-', "‐"); // hyphen
        HOMOGLYPH.put(':', "∶"); // ratio
        // Lower-case Latin -> Cyrillic look-alikes
        HOMOGLYPH.put('a', "а");
        HOMOGLYPH.put('c', "с");
        HOMOGLYPH.put('e', "е");
        HOMOGLYPH.put('i', "і");
        HOMOGLYPH.put('j', "ј");
        HOMOGLYPH.put('o', "о");
        HOMOGLYPH.put('p', "р");
        HOMOGLYPH.put('s', "ѕ");
        HOMOGLYPH.put('x', "х");
        HOMOGLYPH.put('y', "у");
        // Upper-case Latin -> Cyrillic look-alikes
        HOMOGLYPH.put('A', "А");
        HOMOGLYPH.put('B', "В");
        HOMOGLYPH.put('C', "С");
        HOMOGLYPH.put('E', "Е");
        HOMOGLYPH.put('H', "Н");
        HOMOGLYPH.put('I', "І");
        HOMOGLYPH.put('J', "Ј");
        HOMOGLYPH.put('K', "К");
        HOMOGLYPH.put('M', "М");
        HOMOGLYPH.put('O', "О");
        HOMOGLYPH.put('P', "Р");
        HOMOGLYPH.put('S', "Ѕ");
        HOMOGLYPH.put('T', "Т");
        HOMOGLYPH.put('X', "Х");
        HOMOGLYPH.put('Y', "У");
    }

    static {
        // %uXXXX (IIS / older Microsoft stacks), one %u per UTF-16 code unit.
        charEnc("alt", "u_encoding", "%uXXXX (IIS)", cp -> {
            StringBuilder sb = new StringBuilder();
            for (char c : Character.toChars(cp)) {
                sb.append(String.format("%%u%04x", (int) c));
            }
            return sb.toString();
        });

        // Overlong 2-byte UTF-8 for ASCII (e.g. '/' -> %C0%AF). Non-ASCII left unchanged.
        charEnc("alt", "utf8_overlong", "UTF-8 overlong 2-byte (ASCII)", cp -> {
            if (cp <= 0x7F) {
                int b1 = 0xC0 | (cp >> 6);
                int b2 = 0x80 | (cp & 0x3F);
                return String.format("%%%02X%%%02X", b1, b2);
            }
            return raw(cp);
        });

        // Overlong 3-byte UTF-8 for ASCII, e.g. '<' -> %E0%80%BC.
        charEnc("alt", "utf8_overlong3", "UTF-8 overlong 3-byte (ASCII)", cp -> {
            if (cp <= 0x7F) {
                return String.format("%%E0%%%02X%%%02X", 0x80 | ((cp >> 6) & 0x3F), 0x80 | (cp & 0x3F));
            }
            return raw(cp);
        });

        // Overlong 4-byte UTF-8 for ASCII, e.g. '<' -> %F0%80%80%BC.
        charEnc("alt", "utf8_overlong4", "UTF-8 overlong 4-byte (ASCII)", cp -> {
            if (cp <= 0x7F) {
                return String.format("%%F0%%80%%%02X%%%02X", 0x80 | ((cp >> 6) & 0x3F), 0x80 | (cp & 0x3F));
            }
            return raw(cp);
        });

        // UTF-7 modified-base64 run per character, e.g. '<' -> +ADw-
        charEnc("alt", "utf7", "UTF-7 (+..-)", cp -> {
            char[] cs = Character.toChars(cp);
            byte[] bytes = new byte[cs.length * 2];
            for (int i = 0; i < cs.length; i++) {
                bytes[2 * i] = (byte) (cs[i] >> 8);
                bytes[2 * i + 1] = (byte) (cs[i] & 0xFF);
            }
            return "+" + Base64.getEncoder().withoutPadding().encodeToString(bytes) + "-";
        });

        // Fullwidth forms (NFKC-normalize back to ASCII): '<' -> ＜, ' ' -> ideographic space.
        charEnc("alt", "fullwidth", "Fullwidth / NFKC", cp -> {
            if (cp == ' ') {
                return "　";
            }
            if (cp >= 0x21 && cp <= 0x7E) {
                return new String(Character.toChars(cp + 0xFEE0));
            }
            return raw(cp);
        });

        // Visual look-alike characters (homoglyphs); unmapped characters left unchanged.
        charEnc("alt", "homoglyph", "Homoglyph (look-alike)", cp -> {
            if (cp <= 0xFFFF) {
                String h = HOMOGLYPH.get((char) cp);
                if (h != null) {
                    return h;
                }
            }
            return raw(cp);
        });
    }

    static {
        // Extra double-layer combinations (defined here so the base encoders above are registered).
        CharEncoder url = byId("url_upper");
        charEnc("double", "overlong_url", "UTF-8 overlong then URL", compose(byId("utf8_overlong"), url));
        charEnc("double", "unicode_html", "\\uXXXX then HTML dec", compose(byId("unicode_u"), byId("html_dec")));
        charEnc("double", "html_dec_x2", "HTML dec then HTML dec", compose(byId("html_dec"), byId("html_dec")));
    }

    /**
     * A character encoder that URL-encodes {@code n} times using the minimal convention: the first
     * pass is {@code %XX}; each further pass re-encodes only the percent sign. So n=1 gives
     * {@code %3C}, n=2 gives {@code %253C}, n=3 gives {@code %25253C}, etc.
     */
    public static CharEncoder urlTimes(int n) {
        int layers = Math.max(1, n);
        return cp -> {
            StringBuilder prefix = new StringBuilder("%");
            for (int i = 1; i < layers; i++) {
                prefix.append("25");
            }
            StringBuilder sb = new StringBuilder();
            for (byte b : utf8(cp)) {
                sb.append(prefix).append(String.format("%02X", b & 0xFF));
            }
            return sb.toString();
        };
    }

    // ---- string-level encoders --------------------------------------------

    private static final List<Named<StringEncoder>> STRING_ENCODERS = new ArrayList<>();

    private static void strEnc(String id, String label, StringEncoder e) {
        STRING_ENCODERS.add(new Named<>("string", id, label, e));
    }

    static {
        strEnc("base64", "Base64",
                s -> Base64.getEncoder().encodeToString(s.getBytes(StandardCharsets.UTF_8)));

        strEnc("base64url", "Base64 URL-safe",
                s -> Base64.getUrlEncoder().encodeToString(s.getBytes(StandardCharsets.UTF_8)));

        strEnc("base64_nopad", "Base64 (no padding)",
                s -> Base64.getEncoder().withoutPadding().encodeToString(s.getBytes(StandardCharsets.UTF_8)));

        strEnc("hex_string", "Hex string", s -> {
            StringBuilder sb = new StringBuilder();
            for (byte b : s.getBytes(StandardCharsets.UTF_8)) {
                sb.append(String.format("%02x", b & 0xFF));
            }
            return sb.toString();
        });

        strEnc("hex_url", "Hex URL (%XX)", s -> {
            StringBuilder sb = new StringBuilder();
            for (byte b : s.getBytes(StandardCharsets.UTF_8)) {
                sb.append('%').append(String.format("%02x", b & 0xFF));
            }
            return sb.toString();
        });
    }

    // ---- accessors ---------------------------------------------------------

    public static List<Named<CharEncoder>> charEncoders() {
        return CHAR_ENCODERS;
    }

    public static List<Named<StringEncoder>> stringEncoders() {
        return STRING_ENCODERS;
    }
}
