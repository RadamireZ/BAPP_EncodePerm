package com.encodeperm;

import com.encodeperm.Encoders.CharEncoder;
import com.encodeperm.Encoders.Named;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * Turns a request template marked up with {@code <encodeperm>...</encodeperm>} tags into a list of
 * concrete request strings.
 *
 * <p>Every Unicode code point that appears <em>between</em> a tag pair becomes a "slot". Each slot
 * is independently encoded with one of the selected {@link CharEncoder}s, and the engine enumerates
 * the full cartesian product of slot/encoder choices — i.e. "all the encoding, one character at a
 * time, every combination". The first variant returned is always the untouched original (tags
 * removed, nothing encoded).
 */
public final class RequestVariantEngine {

    public static final String OPEN_TAG = "<encodeperm>";
    public static final String CLOSE_TAG = "</encodeperm>";

    /** Safety cap on generated variants. */
    public static final int VARIANT_CAP = 10_000;

    private RequestVariantEngine() {
    }

    /** One generated request plus a short description of what was injected. */
    public static final class Variant {
        public final String request;
        public final String payloadLabel;
        public final boolean original;

        Variant(String request, String payloadLabel, boolean original) {
            this.request = request;
            this.payloadLabel = payloadLabel;
            this.original = original;
        }
    }

    /** Result of a generation run. */
    public static final class Result {
        public final List<Variant> variants;
        public final int slotCount;
        public final long totalCombinations;
        public final boolean truncated;

        Result(List<Variant> variants, int slotCount, long totalCombinations, boolean truncated) {
            this.variants = variants;
            this.slotCount = slotCount;
            this.totalCombinations = totalCombinations;
            this.truncated = truncated;
        }
    }

    /** A piece of the template: either literal text, or a single code-point slot to encode. */
    private static final class Part {
        final String literal;   // non-null => literal
        final int codePoint;    // valid when literal == null

        Part(String literal, int codePoint) {
            this.literal = literal;
            this.codePoint = codePoint;
        }
    }

    private static List<Part> parse(String template, int[] slotCountOut) {
        List<Part> parts = new ArrayList<>();
        int slots = 0;
        int idx = 0;
        while (idx <= template.length()) {
            int open = template.indexOf(OPEN_TAG, idx);
            if (open < 0) {
                parts.add(new Part(template.substring(idx), 0));
                break;
            }
            if (open > idx) {
                parts.add(new Part(template.substring(idx, open), 0));
            }
            int innerStart = open + OPEN_TAG.length();
            int close = template.indexOf(CLOSE_TAG, innerStart);
            if (close < 0) {
                // Unterminated tag: keep the rest verbatim so the user can see their mistake.
                parts.add(new Part(template.substring(open), 0));
                break;
            }
            String inner = template.substring(innerStart, close);
            for (int cp : inner.codePoints().toArray()) {
                parts.add(new Part(null, cp));
                slots++;
            }
            idx = close + CLOSE_TAG.length();
        }
        slotCountOut[0] = slots;
        return parts;
    }

    /** True if the template contains at least one well-formed tag pair. */
    public static boolean hasMarker(String template) {
        int open = template.indexOf(OPEN_TAG);
        return open >= 0 && template.indexOf(CLOSE_TAG, open + OPEN_TAG.length()) >= 0;
    }

    private static long product(List<List<String>> lists) {
        long n = 1;
        for (List<String> l : lists) {
            int s = Math.max(1, l.size());
            if (n > Long.MAX_VALUE / s) {
                return Long.MAX_VALUE;
            }
            n *= s;
        }
        return n;
    }

    /** Build the full request by splicing one chosen string per slot (in slot order). */
    private static String render(List<Part> parts, String[] slotValues) {
        StringBuilder sb = new StringBuilder();
        int slot = 0;
        for (Part p : parts) {
            if (p.literal != null) {
                sb.append(p.literal);
            } else {
                sb.append(slotValues[slot++]);
            }
        }
        return sb.toString();
    }

    /**
     * Every candidate representation for one marked character, de-duplicated and in a stable order:
     * the original character first, then (optionally) its upper/lower case variants, and every
     * selected encoder applied to each of those base forms. Keeping the original means a marked
     * character may always stay unencoded within a permutation.
     */
    private static List<String> slotCandidates(int cp, List<Named<CharEncoder>> encoders,
                                                boolean casePermutations) {
        Set<String> out = new LinkedHashSet<>();
        out.add(new String(Character.toChars(cp)));

        List<Integer> bases = new ArrayList<>();
        bases.add(cp);
        if (casePermutations && Character.isLetter(cp)) {
            int lower = Character.toLowerCase(cp);
            int upper = Character.toUpperCase(cp);
            if (lower != cp) {
                bases.add(lower);
            }
            if (upper != cp && upper != lower) {
                bases.add(upper);
            }
        }
        for (int base : bases) {
            out.add(new String(Character.toChars(base))); // case variant, unencoded (e.g. A / a)
            for (Named<CharEncoder> e : encoders) {
                out.add(e.encoder.encode(base));
            }
        }
        return new ArrayList<>(out);
    }

    /**
     * Generate the original request plus every combination of the marked slots. Each slot
     * independently ranges over its {@link #slotCandidates}: the original character, optional
     * upper/lower case variants, and each selected encoder applied to each of those forms.
     */
    public static Result generate(String template, List<Named<CharEncoder>> encoders,
                                  boolean casePermutations) {
        int[] slotCountOut = new int[1];
        List<Part> parts = parse(template, slotCountOut);
        int slots = slotCountOut[0];

        int[] slotCps = new int[slots];
        int si = 0;
        for (Part p : parts) {
            if (p.literal == null) {
                slotCps[si++] = p.codePoint;
            }
        }

        List<Variant> out = new ArrayList<>();
        Set<String> seen = new LinkedHashSet<>();

        // Row 0: original, tags stripped, nothing encoded.
        String[] originalValues = new String[slots];
        for (int i = 0; i < slots; i++) {
            originalValues[i] = new String(Character.toChars(slotCps[i]));
        }
        String original = render(parts, originalValues);
        out.add(new Variant(original, "(original)", true));
        seen.add(original);

        if (slots == 0) {
            return new Result(out, slots, 0, false);
        }

        List<List<String>> cand = new ArrayList<>();
        for (int i = 0; i < slots; i++) {
            cand.add(slotCandidates(slotCps[i], encoders, casePermutations));
        }
        long total = product(cand);

        int[] choice = new int[slots];
        String[] values = new String[slots];
        boolean truncated = false;
        while (true) {
            StringBuilder payload = new StringBuilder();
            for (int i = 0; i < slots; i++) {
                values[i] = cand.get(i).get(choice[i]);
                payload.append(values[i]);
            }
            String req = render(parts, values);
            if (seen.add(req)) {
                out.add(new Variant(req, payload.toString(), false));
                if (out.size() >= VARIANT_CAP) {
                    truncated = !isLast(choice, cand);
                    break;
                }
            }
            // odometer increment; each digit's base is that slot's candidate-list size
            int p = slots - 1;
            while (p >= 0) {
                choice[p]++;
                if (choice[p] < cand.get(p).size()) {
                    break;
                }
                choice[p] = 0;
                p--;
            }
            if (p < 0) {
                break;
            }
        }
        return new Result(out, slots, total, truncated);
    }

    private static boolean isLast(int[] choice, List<List<String>> cand) {
        for (int i = 0; i < choice.length; i++) {
            if (choice[i] < cand.get(i).size() - 1) {
                return false;
            }
        }
        return true;
    }
}
