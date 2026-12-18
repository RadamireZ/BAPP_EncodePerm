# EncodePerm

**EncodePerm** is a Burp Suite extension for **encoding-permutation attacks** — think
[Hackvertor](https://github.com/PortSwigger/hackvertor) crossed with Intruder.

You mark one or more characters of an HTTP request with `<encodeperm>...</encodeperm>` tags.
EncodePerm then takes **each marked character, one character at a time**, encodes it with every
encoding you selected, and enumerates **every combination** across the marked characters. It sends
the original request first, then all the permutations, like an Intruder attack, and shows the
results (status, length, time) in a table — with the request and response for every row, or just
status and size in **memory-free** mode.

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
- [Zero-width / combining insertion](#zero-width--combining-insertion)
- [Whole-region encoders](#whole-region-encoders)
- [Memory and storage modes](#memory-and-storage-modes)
- [Build](#build)
- [Install in Burp Suite](#install-in-burp-suite)
- [Usage walkthrough](#usage-walkthrough)
- [Options](#options)
- [Project layout](#project-layout)
- [License](#license)

---

## Key idea: one character at a time

Every encoder in EncodePerm is a **per-character** encoder: it maps a single Unicode code point to
one textual representation. Because encoding happens per character, EncodePerm can **mix encodings
across the characters** you marked, and can also leave any individual character **unencoded**:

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
3. Tick the encoders to try, set the options, and press **Start attack**.
4. EncodePerm asks what to keep in memory (see [Memory and storage modes](#memory-and-storage-modes)),
   then sends the **original request first**, followed by one request per combination. Click any row
   to inspect its request/response (when stored).

---

## Permutations

Every Unicode code point **between** a tag pair becomes a *slot*. Each slot independently ranges over
its own set of representations — one character at a time — and EncodePerm enumerates the full
cartesian product across slots. Each slot always includes the **original** (unencoded) form, so the
attack covers fully-encoded, partially-encoded, case-varied and original forms in one run.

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
capped by **Max permutations** (configurable, default 10,000); the status bar reports when the full
space was truncated.

---

## Single-layer encoders

Each maps one character to one representation. Examples shown for `<` and `A`.

| Encoder | `<` | `A` |
|---|---|---|
| URL `%XX` (upper) | `%3C` | `%41` |
| URL `%xx` (lower) | `%3c` | `%41` |
| URL `%Xx` (mixed case) | `%3c` | `%41` |
| HTML decimal `&#N;` | `&#60;` | `&#65;` |
| HTML decimal, no semicolon | `&#60` | `&#65` |
| HTML decimal, zero-padded | `&#0000060;` | `&#0000065;` |
| HTML hex `&#xN;` (lower) | `&#x3c;` | `&#x41;` |
| HTML hex `&#xN;` (upper) | `&#x3C;` | `&#x41;` |
| HTML hex, mixed case | `&#x3c;` | `&#x41;` |
| HTML hex, zero-padded | `&#x000003c;` | `&#x0000041;` |
| HTML decimal + TAB terminator | `&#60` + tab | `&#65` + tab |
| HTML decimal + newline terminator | `&#60` + newline | `&#65` + newline |
| HTML named entity | `&lt;` | `&#65;` (fallback) |
| JS/JSON `\uXXXX` | `<` | `A` |
| ES6 `\u{...}` | `\u{3c}` | `\u{41}` |
| JS `\xXX` | `\x3c` | `\x41` |
| JS octal `\NNN` | `\74` | `\101` |
| CSS `\XX ` | `\3c ` | `\41 ` |
| Hex `0xNN` | `0x3c` | `0x41` |
| Decimal code (bare) | `60` | `65` |
| Hex code (bare) | `3c` | `41` |
| Raw (unchanged) | `<` | `A` |

Mixed-case only differs from upper/lower when a hex digit is a letter, e.g. `é` -> `%C3%a9`.

---

## Double-layer encoders

These apply one scheme and then **re-encode the whole result with a second scheme** — genuine
two-layer encoding, still driven one character at a time. Examples for `<`.

| Encoder | `<` |
|---|---|
| HTML dec then URL | `%26%23%36%30%3B` |
| HTML hex then URL | `%26%23%78%33%63%3B` |
| `\uXXXX` then URL | `%5C%75%30%30%33%63` |
| URL then HTML dec | `&#37;&#51;&#67;` |
| UTF-8 overlong then URL | `%25%43%30%25%42%43` |
| `\uXXXX` then HTML dec | `&#92;&#117;&#48;&#48;&#51;&#99;` |
| HTML dec then HTML dec | `&#38;&#35;&#54;&#48;&#59;` |

Repeated URL encoding is a separate control: see **URL encode x N** in [Options](#options). N=2
gives `%253C`, N=3 `%25253C`, and so on (each extra layer re-encodes the percent sign).

---

## Space substitutions

An optional group that replaces a **space** (`U+0020`) with an alternative separator — handy when a
filter rejects spaces but accepts something else. They only affect spaces; any other marked
character is left unchanged, and they enter the permutation like every other encoder. Off by default.

| Encoder | space becomes |
|---|---|
| horizontal tab | `%09` |
| line feed | `%0A` |
| form feed | `%0C` |
| carriage return | `%0D` |
| vertical tab | `%0B` |
| null byte | `%00` |
| non-breaking space (Latin-1) | `%A0` |
| non-breaking space (UTF-8) | `%C2%A0` |
| line separator (U+2028) | `%E2%80%A8` |
| paragraph separator (U+2029) | `%E2%80%A9` |
| next line / NEL | `%C2%85` |
| file / group / record / unit separator | `%1C` / `%1D` / `%1E` / `%1F` |
| literal backslash-t | `\t` |
| literal backslash-n | `\n` |
| plus (form-urlencoded) | `+` |

---

## Alternative / Unicode encoders

More advanced representations, especially useful against decoders and normalizers. Examples for `<`.

| Encoder | `<` |
|---|---|
| `%uXXXX` (IIS) | `%u003c` |
| UTF-8 overlong 2-byte (ASCII) | `%C0%BC` |
| UTF-8 overlong 3-byte (ASCII) | `%E0%80%BC` |
| UTF-8 overlong 4-byte (ASCII) | `%F0%80%80%BC` |
| UTF-7 (`+..-`) | `+ADw-` |
| Fullwidth / NFKC | `＜` |
| Homoglyph (look-alike) | `‹` |

Notes:

- **UTF-8 overlong** only applies to ASCII (code points up to `0x7F`); other characters are left
  unchanged.
- **Fullwidth** forms NFKC-normalize back to ASCII, so they bypass filters that check before
  normalization; space maps to the ideographic space `U+3000`.
- **Homoglyph** uses visual look-alikes (mostly Cyrillic) for a curated set — most ASCII letters
  (`a c e i j o p s x y` and `A B C E H I J K M O P S T X Y`) plus symbols (`< > / \ ' " ; . - :`);
  unmapped characters are left unchanged. Look-alikes are not guaranteed to normalize.

---

## Zero-width / combining insertion

An optional group that **appends an invisible character** after each marked character, to break
signature matching without changing the visible text. Applied one character at a time, so it enters
the permutation. Off by default.

| Encoder | effect on `<` |
|---|---|
| Append ZERO WIDTH SPACE (U+200B) | `<` + U+200B |
| Append ZERO WIDTH NON-JOINER (U+200C) | `<` + U+200C |
| Append ZERO WIDTH JOINER (U+200D) | `<` + U+200D |
| Append ZERO WIDTH NO-BREAK SPACE (U+FEFF) | `<` + U+FEFF |
| Append COMBINING ACUTE (U+0301) | `<` + U+0301 |

---

## Whole-region encoders

Unlike every other group, these are **not per-character**: they take the entire text between a tag
pair and encode it as one blob (and encode each tag pair independently if there are several). Useful
when the attacked parameter is itself Base64/hex. They run in addition to the per-character
permutations. Off by default. Example for `<encodeperm>admin</encodeperm>`:

| Encoder | marked text becomes |
|---|---|
| Base64 | `YWRtaW4=` |
| Base64 URL-safe | `YWRtaW4=` |
| Base64 (no padding) | `YWRtaW4` |
| Hex | `61646d696e` |
| Hex URL (`%XX`) | `%61%64%6d%69%6e` |

---

## Memory and storage modes

Big permutation runs can produce a lot of data. EncodePerm never writes to disk, and to keep memory
under control it **streams** generation (it does not build the whole list up front) and, before an
attack starts, asks — like Intruder — what to keep:

- **Requests + responses** — full detail; both editors work for every row. Most memory.
- **Responses only** — keep responses (for inspection), drop the sent requests.
- **Requests only** — keep the sent requests, drop responses (responses are usually the big part).
- **Memory-free** — store **nothing** per row except the payload reference, **status** and
  **response size**. Each request is sent and discarded; the request/response editors stay empty.
  Use this for very large runs.

Combined with **Max permutations**, this lets you generate and fire large permutation sets without
running out of memory.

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
4. Tick the encoders you want and set the options (case permutations, URL encode x N, max
   permutations, ...).
5. (Optional) **Preview payloads** to see the variant list without sending.
6. **Start attack**, choose a storage mode, and watch the table fill: `#`, payload, status, length,
   time. Use **Stop** to cancel.
7. Click a row to view its request and response (when stored).

---

## Options

- **Host / Port / HTTPS** — target service; auto-filled from the request you send over.
- **Update Content-Length** — recompute `Content-Length` for each variant when the marked region is
  in the body (on by default).
- **Case permutations** — each marked **letter** also varies between upper and lower case, combined
  with the encodings. Marking `ab` yields `ab`, `aB`, `Ab`, `AB` and every encoded form. Off by
  default.
- **URL encode x N** — apply URL encoding N times. N=1 gives `%3C`, N=2 `%253C`, N=3 `%25253C`. On
  by default with N=2.
- **Max permutations** — hard cap on generated requests (default 10,000). Raise it for exhaustive
  runs; pair with **Memory-free** storage for large values.
- **Wrap selection** — wrap the current editor selection in the EncodePerm tags.
- **Preview payloads** — generate the variant list without sending (up to 5,000 for the preview).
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
    └── RequestVariantEngine.java    tag parsing + streaming permutation generation
```

---

## License

[MIT](LICENSE).
