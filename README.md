# EncodePerm

**EncodePerm** is a Burp Suite extension for **encoding-permutation attacks** — think
[Hackvertor](https://github.com/PortSwigger/hackvertor) crossed with Intruder.

You mark one or more characters of an HTTP request with `<encodeperm>...</encodeperm>` tags.
EncodePerm then takes **each marked character, one character at a time**, encodes it with every
encoding you selected, and enumerates **every combination** across the marked characters. It sends
the original request first, then all the permutations, like an Intruder attack, and shows the
results (status, length, time) in a table with the request and response for every row.

This is useful for probing input filters, WAFs, and inconsistent decoders during **authorised**
security testing: the same payload expressed in hundreds of encoding combinations, generated and
fired automatically.

> **Authorised use only.** Only use EncodePerm against systems you own or have explicit written
> permission to test.

---

## Table of contents

- [Key idea: one character at a time](#key-idea-one-character-at-a-time)
- [How it works](#how-it-works)
- [Permutations](#permutations)
- [Single-layer encoders](#single-layer-encoders)
- [Double-layer encoders](#double-layer-encoders)
- [Space substitutions](#space-substitutions)
- [Alternative / Unicode encoders](#alternative--unicode-encoders)
- [Build](#build)
- [Install in Burp Suite](#install-in-burp-suite)
- [Usage walkthrough](#usage-walkthrough)
- [Options](#options)
- [Project layout](#project-layout)
- [License](#license)

---

## Key idea: one character at a time

Every encoder in EncodePerm is a **per-character** encoder: it maps a single Unicode code point to
one textual representation. This is true for the single-layer encoders (e.g. `<` -> `%3C`), the
double-layer encoders (e.g. `<` -> `&#60;` -> `%26%23%36%30%3B`), the space substitutions, and the
alternative/Unicode encoders.

Because encoding happens per character, EncodePerm can **mix encodings across the characters** you
marked, and can also leave any individual character **unencoded**. That is what makes the
permutation space rich:

- mark one character -> get it in every encoding;
- mark several characters -> get every combination of (encoding-or-original) across them.

Multi-byte input is UTF-8 aware (`é` -> `%C3%A9`); characters outside the BMP (e.g. emoji) are
handled via surrogate pairs.

---

## How it works

1. **Right-click** a request anywhere in Burp (Proxy, Repeater, Target, ...) and choose
   **Send request to EncodePerm**. If you had text selected in the request, it is pre-wrapped in the
   tags for you.
2. In the **EncodePerm** tab you see the raw request. Wrap the character(s) you want to attack:

   ```
   GET /search?q=<encodeperm><</encodeperm> HTTP/1.1
   Host: example.com
   ```

   (Select text in the editor and click **Wrap selection** to insert the tags.)
3. Tick the encoders to try and press **Start attack**.
4. EncodePerm sends the **original request first**, then one request per encoding combination.
   Click any row to inspect its request and response.

---

## Permutations

Every Unicode code point **between** a tag pair becomes a *slot*. Each slot independently ranges
over its own set of representations — one character at a time — and EncodePerm enumerates the full
cartesian product across slots.

For one marked character the representations are: the **original** character (it may always stay
unencoded), each selected encoder applied to it, and — when **Case permutations** is on — its
upper/lower case variants and the encoders applied to those too. So the attack covers fully-encoded,
partially-encoded, case-varied and original forms in one run.

**Example** (encoders: URL `%XX` and HTML decimal `&#N;`), marking `ab`:

| char1 | char2 | result |
|---|---|---|
| original | original | `ab` (first/original row) |
| `%61` | original | `%61b` |
| original | `%62` | `a%62` |
| `&#97;` | original | `&#97;b` |
| original | `&#98;` | `a&#98;` |
| `%61` | `%62` | `%61%62` |
| `%61` | `&#98;` | `%61&#98;` |
| `&#97;` | `%62` | `&#97;%62` |
| `&#97;` | `&#98;` | `&#97;&#98;` |

The number of combinations is the product of each marked character's option count. Generation is
capped at **10,000** requests; the status bar reports when the full space was truncated.

---

## Single-layer encoders

Each maps one character to one representation. Examples shown for `<` and `A`.

| Encoder | `<` | `A` |
|---|---|---|
| URL `%XX` (upper) | `%3C` | `%41` |
| URL `%xx` (lower) | `%3c` | `%41` |
| HTML decimal `&#N;` | `&#60;` | `&#65;` |
| HTML decimal, no semicolon | `&#60` | `&#65` |
| HTML decimal, zero-padded | `&#0000060;` | `&#0000065;` |
| HTML hex `&#xN;` (lower) | `&#x3c;` | `&#x41;` |
| HTML hex `&#xN;` (upper) | `&#x3C;` | `&#x41;` |
| HTML hex, zero-padded | `&#x000003c;` | `&#x0000041;` |
| HTML decimal + TAB terminator | `&#60` + tab | `&#65` + tab |
| HTML decimal + newline terminator | `&#60` + newline | `&#65` + newline |
| HTML named entity | `&lt;` | `&#65;` (fallback when no name) |
| JS/JSON `\uXXXX` | `<` | `A` |
| ES6 `\u{...}` | `\u{3c}` | `\u{41}` |
| JS `\xXX` | `\x3c` | `\x41` |
| JS octal `\NNN` | `\74` | `\101` |
| CSS `\XX ` | `\3c ` | `\41 ` |
| Hex `0xNN` | `0x3c` | `0x41` |
| Raw (unchanged) | `<` | `A` |

---

## Double-layer encoders

These apply one scheme and then **re-encode the whole result with a second scheme** — genuine
two-layer encoding, still driven one character at a time. Examples for `<` and `A`.

| Encoder | `<` | `A` |
|---|---|---|
| HTML dec then URL | `%26%23%36%30%3B` | `%26%23%36%35%3B` |
| HTML hex then URL | `%26%23%78%33%63%3B` | `%26%23%78%34%31%3B` |
| `\uXXXX` then URL | `%5C%75%30%30%33%63` | `%5C%75%30%30%34%31` |
| URL then HTML dec | `&#37;&#51;&#67;` | `&#37;&#52;&#49;` |

Repeated URL encoding is a separate control: see **URL encode x N** in [Options](#options). With
N=2 it produces `%253C`, with N=3 `%25253C`, and so on (each extra layer re-encodes the percent
sign). Each double-layer encoder is an ordinary checkbox, so you turn it on or off per scheme.

---

## Space substitutions

An optional group that replaces a **space** (`U+0020`) with an alternative — handy when a filter
rejects spaces but accepts another separator. They only affect spaces; any other marked character
is left unchanged, and like every encoder they are applied one character at a time and enter the
permutation. Off by default.

| Encoder | space becomes |
|---|---|
| horizontal tab | `%09` |
| line feed | `%0A` |
| form feed | `%0C` |
| carriage return | `%0D` |
| vertical tab | `%0B` |
| non-breaking space | `%A0` |
| null byte | `%00` |
| literal backslash-t | `\t` |
| literal backslash-n | `\n` |
| plus (form-urlencoded) | `+` |
| SQL comment | `/**/` |

So marking the space in `a<encodeperm> </encodeperm>b` and enabling tab/LF/CR produces `a b`
(original), `a%09b`, `a%0Ab`, `a%0Db`.

---

## Alternative / Unicode encoders

More advanced representations, especially useful against decoders and normalizers. Examples for `<`,
`A` and space.

| Encoder | `<` | `A` | space |
|---|---|---|---|
| `%uXXXX` (IIS) | `%u003c` | `%u0041` | `%u0020` |
| UTF-8 overlong (ASCII) | `%C0%BC` | `%C1%81` | `%C0%A0` |
| UTF-7 (`+..-`) | `+ADw-` | `+AEE-` | `+ACA-` |
| Fullwidth / NFKC | `＜` | `Ａ` | ideographic space |
| Homoglyph (look-alike) | `‹` | `A` (no map) | (no map) |

Notes:

- **UTF-8 overlong** only applies to ASCII (code points up to `0x7F`); other characters are left
  unchanged.
- **Fullwidth** forms NFKC-normalize back to ASCII, so they bypass filters that check before
  normalization; space maps to the ideographic space `U+3000`.
- **Homoglyph** uses visual look-alikes for a curated set (`< > / \ ' " a c e o p x i`); unmapped
  characters are left unchanged. Look-alikes are not guaranteed to normalize.

---

## Build

Requires **JDK 17+**. The Montoya API is a *compile-only* dependency (Burp provides it at runtime),
so it is **never bundled** into the extension jar.

### Option A — Gradle (wrapper included)

```bash
./gradlew build
# -> build/libs/encodeperm-1.0.0.jar
```

### Option B — plain JDK, no Gradle

```bash
./build.sh
# downloads the Montoya API if needed, then:
# -> build/libs/encodeperm.jar
```

---

## Install in Burp Suite

1. Build the jar (see above).
2. In Burp: **Extensions** -> **Installed** -> **Add**.
3. **Extension type:** Java.
4. **Select file:** the built jar (`build/libs/encodeperm-1.0.0.jar`).
5. Click **Next**. The output should report the extension loaded with no errors, and an
   **EncodePerm** tab appears.

Works in Burp Suite Community or Professional (the extension uses only the public Montoya API).

---

## Usage walkthrough

1. In Proxy history or Repeater, right-click a request -> **Send request to EncodePerm**
   (select the exact character first to have it auto-wrapped).
2. Open the **EncodePerm** tab. Confirm **Host**, **Port**, and **HTTPS** (auto-filled).
3. Make sure the character(s) to attack are wrapped in `<encodeperm>...</encodeperm>` — use
   **Wrap selection** if needed.
4. Tick the encoders you want, and set the options (case permutations, URL encode x N, ...).
5. (Optional) **Preview payloads** to see the variant list without sending.
6. **Start attack.** Watch the table fill: `#`, payload, status, length, time. Use **Stop** to
   cancel.
7. Click a row to view its full request and response in the Burp editors below.

---

## Options

- **Host / Port / HTTPS** — target service; auto-filled from the request you send over, editable for
  manual use.
- **Update Content-Length** — recompute `Content-Length` for each variant when the marked region is
  in the body (on by default).
- **Case permutations** — when enabled, each marked **letter** also varies between upper and lower
  case, combined with the encodings. Marking `ab` then yields `ab`, `aB`, `Ab`, `AB` and every
  encoded form of each. Off by default.
- **URL encode x N** — apply URL encoding N times (minimal convention: each extra layer re-encodes
  the percent sign). N=1 gives `%3C`, N=2 `%253C`, N=3 `%25253C`. On by default with N=2.
- **Wrap selection** — wrap the current editor selection in the EncodePerm tags.
- **Preview payloads** — generate the variant list without sending.
- **Start / Stop** — run or cancel the attack (requests are sent sequentially).
- **Clear results** — empty the table.

---

## Project layout

```
encodeperm/
├── build.gradle                     Gradle build (compile-only Montoya dependency)
├── settings.gradle
├── gradlew, gradlew.bat, gradle/    Gradle wrapper (no local Gradle needed)
├── build.sh                         No-Gradle build (javac + jar)
├── LICENSE                          MIT
├── README.md
└── src/main/java/com/encodeperm/
    ├── EncodePermExtension.java     entry point (implements BurpExtension)
    ├── EncodePermTab.java           Suite tab: template editor, attack table, req/resp viewers
    ├── EncodePermContextMenu.java   "Send request to EncodePerm" context menu
    ├── Encoders.java                per-character encoder registry
    └── RequestVariantEngine.java    tag parsing + permutation generation
```

---

## License

[MIT](LICENSE).
