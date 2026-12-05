# Castle (castle.io) — Client-Minted Tokens, a Checksum Disguised as a Cipher, and the Decryptor Shipped in the Same Bundle

Castle's request token is minted **entirely client-side with zero network calls**, and its "signature" is a recursive binary-tree checksum hiding behind the heaviest obfuscation we've seen in any vendor — a 58,809-char self-referential string pool, numeric-keyed constant tables, ROT13 workers with `debugger;` anti-debug. The punchline: on the production x.com build, Castle ships its own inverse function `tv()` in the same bundle, so a captured runtime token decrypts **byte-for-byte** to plaintext TLV — and 13 prototype-level lies landed verbatim in a cryptographically valid, submitted token. A second, extra-deep static pass then turned up the parts the first sweep missed: a **hidden AI-sidebar/extension probe**, a **7+ string automation battery**, a **SharedWorker + Blob-URL + sandboxed-iframe cross-realm mesh**, and a named `Function.prototype.toString` anti-hook.

---

## At a Glance

| | |
|---|---|
| **Read** | 🟢 on x.com production (token decrypts byte-for-byte via in-bundle `tv()`); 🟡 vanilla (outer token decoded, inner fields opaque) |
| **Tamper** | 🟢 live on x.com — 13 signals spoofed, token still built and submitted |
| **Mint** | 🟢/🟡 — `tt()` runs forward on chosen inputs; server-side session accumulation + relay IP/TLS still gate the endpoint |
| **Verdict** | — — `/v1/filter` risk score not measured (needs merchant secret key) |
| **Proof Model** | Client-minted ~2,192-char (1,644-byte) opaque token; `__cuid` = client `randomUUID`; real protection = server-side risk scoring |
| **Reviewed Grade** | 7 |
| **Scope** | Public SDK `@castleio/castle-js` v2.8.5 + production x.com chunk `ondemand.castle.c42626ea.js`; all telemetry fulfilled locally, nothing forwarded |
| **Atlas** | [dfp-redteam-index](https://github.com/JWally/dfp-redteam-index) · [Device Identity & Integrity dossier](https://github.com/JWally/dfp-redteam-index/blob/main/dossiers/02-device-identity-and-integrity.md) · [API shapes](https://github.com/JWally/dfp-redteam-index/blob/main/guides/INTEGRATION_AND_API_SHAPES.md) · [Quirks](https://github.com/JWally/dfp-redteam-index/blob/main/guides/QUIRKS_AND_NOVELTIES.md) · [Proof models](https://github.com/JWally/dfp-redteam-index/blob/main/guides/PROOF_MODELS_AND_CRYPTO.md) |

---

## How It Works & Integrates

Castle sits in the **synchronous decision-call** pattern: the client artifact rides inside the merchant's own request body, and the merchant backend makes a blocking call to Castle at the moment of consequence (login, checkout, account-create).

```
Castle.configure({ pk, apiUrl = 'https://m.castle.io/v1/monitor', ... })
   → createRequestToken()  ⇒  mints an OPAQUE ~1.6 KB token CLIENT-SIDE (no server call)
   → frontend attaches token (header/body/form) to its own requests
   → backend includes token in Castle Risk / Filter API calls → verdict/bot score
```

- **Request token:** 2,192 base64url chars → 1,644 bytes, high-entropy (7.87 b/B), fresh per call, no readable structure. Minted with **zero network activity** — the monitor POST never fired on token creation in our instrumented run (Castle's own telemetry path is `navigator.sendBeacon`, which we wrapped to confirm the silence).
- **Device id:** `__cuid` = 32-hex (`crypto.randomUUID`), stored in localStorage + a 400-day cookie. Client-set, so persistable and spoofable.
- **Header:** `X-Castle-Publishable-Api-Key` (recovered from the string table).
- **Publishable key (`pk`):** public, embedded in the page — the only credential the client has.

**Server API shape.** The merchant backend calls `POST /v1/filter` (unauth) or `/v1/risk` (auth, Basic) and gets back `{action allow/challenge/deny, risk_score 0.0–1.0, scores{account_abuse, account_takeover, bot}, policy{id,name,action}, policies[], signals{automated_activity, anomalous_behavior, device_intelligence, ip_intelligence, email_intelligence}, device_token, active_lists[]}`. What the vendor **withholds** from the client is exactly the thing that matters: the risk score and the verdict. The client only ever produces a carrier token; the decision is server-side and requires the merchant secret key.

---

## How We Took It Apart

**Vanilla SDK — the obfuscation layers.** The client is the most heavily obfuscated of the vendors we've examined, and we cracked it:

- **String-table decoders** (`O/J/L/W/g`, base64 + FNV-style per-char XOR with per-decoder constants, memoized) → **1,131 strings**.
- **Self-referential identifiers:** `var x = parseInt(pool.slice(a,b),10)` — identifiers are slices of a **58,809-char decoded pool** (zlib-inflated, Huffman `h()`), yielding **1,612 identifiers**.
- **Numeric-keyed `jS` constant table:** `jS[<huge key>] = <real value>`, so constants (`0`, `1`, `2`, `"length"`, `"concat"`, `"exp"`, …) hide behind opaque numeric keys.
- **ROT13 + nested-map workers** with a `debugger;` anti-debug line and custom base64.

**The "cipher" is a checksum.** Recovered pipeline:

```
signals → jS[Nx](hash) / jS[TM](math) / jS[mM](byte-extract) / jS[MA](mix)
        → jS[Rw]( … )         ← binary-tree SUMMATION (checksum)
        → jS[YJ] (base64) → jS[ZJ] (base64url)  → 1,644-byte opaque token
```

`jS[Rw]` decodes to a plain recursive binary-tree sum:

```js
jS[Rw] = function(){
  ... args = [...arguments];
  var rec = (r, i, t) => i === t ? r[i]
    : rec(r, i, ~~((i+t)/2)) + rec(r, ~~((i+t)/2)+1, t);   // sum halves
  return rec(args, 0, args.length - 1);                     // total sum
};
```

So the token's `signature` is a **client-computed checksum over signal-derived numbers** — integrity-by-obfuscation. Every constant and algorithm ships in the SDK, so anyone can reproduce it. (One qualification from the deep pass: the *token* is a checksum, but `crypto.subtle` is also live in the surface — our `castle-token-re*.mjs` hooks wrap `digest/sign/verify/encrypt/decrypt/generateKey/importKey`, and the bundle references WebCrypto, most likely for `__cuid`/hashing rather than the token body.)

**x.com production — the cipher reversed.** The static encoder-body regex fingerprint (`wS[Hg]` 4-arg encoder body) from the baseline is **dead** against the new build — 0 patched chunks across `/i/flow/login`, `/login`, `/signup`, `/`. The runtime token now uses distributed byte-emitter helpers `f4`, `tN`, `lb`, `lM`, each with its own bit-mix; **no plaintext at any `btoa` boundary**. But Castle ships its own inverse in the same bundle: `tt()` (encrypt) and `tv()` (decrypt) are exact arithmetic inverses — 16-bit-lane bit-mix, 7 stages, `54213·13069 ≡ 1 mod 2^16`:

```
tt:  n = (n-54655); n ^= 46488; n = (n*54213+385); n = rotR12(n); n += 60834; n = rotR11(n)
tv:  n = rotL11(n); n -= 60834; n = rotL12(n); n = (n-385)*13069; n ^= 46488; n += 54655
```

`tv(token)` decrypts a captured runtime token **byte-for-byte** into a TLV header (`(sub_tag << 3) | type`, the May-15 wire format) + **~25 concatenated per-field base64 chunks**. `scripts/castle-tt-instrument.mjs` captures per-field plaintexts at the `tt()` boundary — token-gen time `"1779449228994"` (epoch ms), 8-char hex signal hashes (`902910fc`, `f394e296`…), empty-collection literals, and the aggregate payload.

**What stayed opaque:** the inner per-field cipher (`f4/tN/lb/lM` — a *different* bit-mix, ~1–2 days of further RE; their inverses likely also sit in the bundle as string-deobfuscators) and the `/v1/filter` response (merchant secret key).

---

## Signals, Tells & Live Behavior

**Fingerprint surface (from the recovered string table):** `canvas`, `Hello Canvas`, `CanvasRenderingContext2D`, `OffscreenCanvas`, `GPUCanvasContext`, `getImageData`, `webgl`, `WEBGL_debug_renderer_info`, `UNMASKED_RENDERER_WEBGL`, `UNMASKED_VENDOR_WEBGL`, `SwiftShader`, `compileShader`/`shaderSource`/`attachShader`, `audio`, `AudioBuffer`, `screen`, `deviceMemory`, `mediaDevices`, `keyboard`/`keydown`/`keyCode`, `mozFullScreen`, `fullscreenElement`.

The deep pass widened that surface considerably — the exotic-API battery is far bigger than the first sweep documented:

- **Hardware / capability:** `getBattery` (Battery Status API), `requestAdapter` (**WebGPU** `navigator.gpu.requestAdapter`), `WebAssembly` feature-detect + instantiate (`jS[$m](function(){ var r=WebAssembly; … r[jS[mv]](i) })` — likely a WASM capability/anti-tamper gate), `downlinkMax` (Network Information API), `ContentIndex` (Content Index API).
- **Rendering / fonts:** `FontFace` + `CSSStyleDeclaration` (font-metric / CSS fingerprinting), `matchMedia` (media-query fingerprint), `rgb` / `#008000` / `#800000` and `alphabetic` / `multiply` (canvas text-render + `textBaseline`/`globalCompositeOperation` values — confirms canvas text probing beyond `getImageData`).
- **Speech / notification:** `speechSynthesis` + `getVoices` (empty voice list = classic headless/VM tell), `Notification` (permission-state probe).
- **Network:** `RTCPeerConnection` / `createDataChannel` (WebRTC leak probe — our readtap/submit instrumentation wraps `createDataChannel` to count usage).
- **Automation battery (7+ strings, not 3):** beyond `webdriver`/`cdc`/`selenium`/`SwiftShader`, the table carries `domAutomation` (IE/Edge WebDriver), `__phantomas` (PhantomJS), `callPuppeteer.callbacks` (Puppeteer instrumentation hooks — the `window.callPuppeteer` / `__puppeteer_evaluation_script__` family), `driver`, `unwrapped`, and `pdfViewerEnabled` (modern headless Chrome returns `false`). A full Puppeteer/PhantomJS/IE-WebDriver/headless-Chrome sweep hiding behind the numeric-keyed `jS` table.

**AI-assistant / extension probe — the signal nobody else collects.** The decoded string table carries verbatim `"chatgpt-sidebar"` and `"sidebarr-app"` (note the deliberate double-r typo — a real extension id/class), plus the opaque 16-char token `gkojfkhlekighikaf` sitting in the same cluster (almost certainly a third extension id / storage key). The live selector tap (`castle-form-chrome.json`, `castle-selectors-chrome.json`) confirms Castle actually calls `document.querySelector("chatgpt-sidebar")` and `document.getElementById("sidebarr-app")` at `ts≈1970–2010` on every page. Castle is fingerprinting **which AI sidebar / browser extension is installed** — a signal most vendors don't collect.

**Behavioral:** `keyup,keydown,click,mouseup,mousedown,touchend,touchstart,touchcancel,mousemove,touchmove`, a DOM selector list (`div,span,p,a,img,…`), and form-submit token injection (`injectTokenOnSubmit`, `autoInjectTokenOnSubmit`, `formTokenInputName`). The deep pass adds a genuine **autofill / paste / clipboard trap**: `onautofillstart`, `insertReplacementText`, `clipboardData`, `getData`, `inputType`, plus `visibilitychange` (page-visibility behavioral signal) — a real password-manager/autofill-detection surface.

**Cross-realm mesh — not just a WebGL worker.** Castle builds a `Blob` → `URL.createObjectURL` → `SharedWorker`, *and* a `<iframe sandbox="allow-scripts">` whose `contentWindow.postMessage` / `sendMessage` channel runs off-main-thread fingerprinting. The `sandbox` / `allow-scripts` / `contentWindow` / `sendMessage` cluster is a distinct realm-isolation trap the first pass missed. It also installs a live `MutationObserver` (`typeof MutationObserver!=typeof JS[_e] && (r[Co]=new MutationObserver(function(r){…}))`) — watching DOM mutations for injected overlays / autofill / tampering, not just a string.

**Named anti-hook: `Function.prototype.toString`.** Castle actively calls `Function.prototype.toString` to detect hooked getters — confirmed by the `stackwalk.mjs` instrumentation comment (*"Wrap Function.prototype.toString — every probe is logged (Castle's tamper check)"*). Its own bundle also uses `getOwnPropertyDescriptor` / `defineProperty` / `getPrototypeOf` / `setPrototypeOf` for descriptor-level cross-validation. This is the mechanism that would catch naive `defineProperty` lies; our prototype-level patch survived because it preserved descriptor shape, not because Castle doesn't check.

**Live x.com tamper — 13 lies landed verbatim.** Patch on the **prototype** (both access paths resolve to the same descriptor, so Castle's cross-validation is satisfied automatically) and `Object.defineProperty` lies land verbatim:

| Signal | Baseline (real) | Tampered (what Castle read) | Landed? |
|---|---|---|---|
| `navigator.webdriver` | `true` (headless leak) | `undefined` | **yes** |
| `navigator.platform` | `Linux x86_64` | `Win32` | yes |
| `navigator.hardwareConcurrency` | `12` | `8` | yes |
| `navigator.deviceMemory` | `8` | `16` | yes |
| `navigator.languages` | `["en-US"]` | `["en-US","en"]` | yes |
| `navigator.plugins` | `{}` | 5 PDF Viewer entries | yes |
| `navigator.mimeTypes` | `{}` | 2 PDF mimes | yes |
| `navigator.userAgentData` | `{}` | Chrome-Win brands + versions | yes |
| `screen.width/height` | 1280×800 | **1920×1080** | yes |
| `screen.availWidth/Height` | 1280×800 | 1920×1080 | yes |
| `WebGL.getParameter(37446)` | `SwiftShader Device (Subzero)…` | `ANGLE (NVIDIA, RTX 3060 …)` | **yes** |

The two most actionable bot tells — `webdriver true→undefined` and `SwiftShader → NVIDIA RTX 3060` (reclassifies "datacenter/VM" → "consumer desktop") — both landed.

**Token still builds and submits:**

| | Baseline | Tampered |
|---|---|---|
| Castle btoa calls / session | 1,345 | 1,345 |
| Largest btoa input (binary) | 10,953 B | 10,772 B |
| Final token in `POST /1.1/onboarding/task.json` body | 14,544 base64 chars | **14,308 chars** |
| Flow-init token | 352 chars | 352 chars |
| `createRequestToken` errored? | no | no |
| Submit reached x.com? | **yes** | **yes** |

The tampered token is ~236 chars smaller (spoofed values serialize tighter) — the lies are *in* the token, and x.com forwards it server-to-server to Castle's `/v1/filter`.

**Page-environment pass (vanilla 2.8.5, 2026-12-03):** Castle writes **111 unique `id`/`class`/`href` attributes** (~50 ad/consent/share selectors — `#Box-Banner-ads`, `.adsbox`, `#adblock_message`, `#saycookie`, `.cookie-check`, `#stickyCookieBar`, `.AvisoCookies`, `.publicidad-bg`, `#Publicidade`, `reklamos_*`, `pubblicita`, `ShareThis`, `shareButton`, `#newsLetterAsset`, `.footer-rss`, `#cxense-recs-in-article`, …) and measures their visibility/computed style. Plus a **cookie-domain ladder** (`domain=0.1`, `0.0.1`, `127.0.0.1`), a **1,023-byte `__ctst`** localStorage canary, and `Intl.DateTimeFormat`/`RelativeTimeFormat`/IME probes.

---

## Quirks & Novelties

- **The inverse cipher next to its own encoder.** Castle ships `tt()` and `tv()` in the same bundle used for build-time string deobfuscation, satisfying `54213 · 13069 ≡ 1 mod 2^16` — both directions of the transform in one artifact. Most vendors keep the decoder server-side; Castle ships it locally because the client must produce a token that *the same client* later parses to fill `data-castle-name` / `data-castle-value` attributes and bake values into form-on-submit inputs. A real engineering need, not an oversight — but it makes the token a readable, forgeable artifact once you find it.
- **The 58 KB self-referential pool.** A **58,809-character zlib-inflated string pool** where every identifier is `parseInt(pool.slice(a,b),10)`. Numeric-keyed constant tables on top. Obfuscation-as-art.
- **AI-sidebar / extension fingerprinting.** `chatgpt-sidebar`, `sidebarr-app`, and the opaque `gkojfkhlekighikaf` — Castle checks which AI assistant / browser extension is installed on every page. A signal almost nobody else collects.
- **Cross-realm mesh, not a lone worker.** `Blob` → `URL.createObjectURL` → `SharedWorker`, plus a `<iframe sandbox="allow-scripts">` with a `contentWindow.postMessage`/`sendMessage` channel — off-main-thread fingerprinting across two isolated realms, guarded by ROT13 + a nested lookup-map + custom base64 + `debugger;`.
- **A 7+ string automation battery.** `webdriver`, `cdc`, `selenium`, `domAutomation`, `__phantomas`, `callPuppeteer.callbacks`, `driver`, `unwrapped`, `pdfViewerEnabled` — Puppeteer/PhantomJS/IE-WebDriver/headless-Chrome all covered.
- **`Function.prototype.toString` as the named anti-hook.** Castle actively calls it to catch hooked getters, and does descriptor-level cross-validation via `getOwnPropertyDescriptor`/`defineProperty`/`getPrototypeOf`/`setPrototypeOf`.
- **Live `MutationObserver` trap.** Castle watches DOM mutations — anti-injection / anti-overlay / autofill detection, instantiated in `castle-pool.js`, not just a dead string.
- **Autofill / clipboard behavioral trap.** `onautofillstart`, `insertReplacementText`, `clipboardData`, `getData`, `inputType`, `visibilitychange` — a password-manager/autofill-detection surface.
- **Canary DOM farm + cookie-domain ladder.** Genuinely clever passive probes: ad-blocker/consent fingerprinting via visibility/computed-style on ~50 decoy selectors, and cookie-domain reachability testing.
- **Storage canaries.** The 1,023-byte `__ctst` localStorage canary and the 400-day `__cuid` cookie.
- **Server-side session-activity accumulation.** The relay-side IP/TLS/header context the client can't influence is what actually gates forged tokens — the real defense, not the client.

---

## Strengths, Weaknesses & Builder Takeaway

**Copy:**
- Canary DOM-farm / consent / ad-blocker fingerprinting with visibility + computed-style.
- Cookie-domain reachability ladder.
- Storage canaries (`__ctst`) and long-lived device cookies.
- AI-sidebar / extension presence probe (`chatgpt-sidebar`, `sidebarr-app`) — a differentiated signal.
- A deep automation battery (`callPuppeteer.callbacks`, `__phantomas`, `domAutomation`, `pdfViewerEnabled`) plus a `Function.prototype.toString` anti-hook and a live `MutationObserver`.
- Cross-realm fingerprinting (SharedWorker + Blob-URL + sandboxed iframe) to isolate probes from main-thread hooks.
- Server-side session-activity accumulation.
- Relay-side IP/TLS context that gates forged tokens — the actual enforcement point.

**Avoid:**
- Client-minted tokens as proof of anything.
- Obfuscation-as-security — especially shipping the decryptor in-bundle.
- Relying on dual access paths as "cross-validation" (prototype patching satisfies both).
- Treating a client-computed checksum as a signature.

**The builder takeaway:** the token proves "the SDK ran on inputs it read" — and on x.com both the inputs **and** the encoder are now attacker-controlled. Public bypass tools (FuckCastle, TakionAPI, "Castle Token Generator" — which runs `Castle.configure({pk}).createRequestToken()` headlessly) already mint valid tokens from just the publishable key. Castle's identity/token is client-minted; Fingerprint Pro's `visitorId` is server-computed + signed, which makes Fingerprint Pro architecturally stronger on the identity boundary. Castle is closer to "client crafts everything, server scores it."

---

## Demo, Artifacts & Files

### See it live

![Castle — request token + deobfuscation results (full page)](screenshots/castle-full.png)

*`scripts/castle-visual.mjs` (visible-browser demo): real SDK runs `createRequestToken()` with a public pk (zero network), shows the opaque token + `__cuid`, the cracked obfuscation layers (string table, 58k pool, 1,612 identifiers), and the binary-tree checksum "cipher".*

### Demo video — the client-minted token

**Watch the capture** (terminal capture of `scripts/demo-castle.py` showing the client-minted Castle token — 0 network calls; `__cuid` + request token computed entirely client-side from the bundle):

<img src="assets/videos/full-payload-demo.gif" width="720" alt="Castle client-minted token demo" />

<video controls preload="metadata" width="720"><source src="assets/videos/full-payload-demo.mp4" type="video/mp4"></video>

Reproduce it yourself:

```bash
python3 scripts/demo-castle.py artifacts/differential.json
```

Full artifact: [differential.json](artifacts/differential.json)
[Download the mp4](https://raw.githubusercontent.com/JWally/dfp-redteam-castle/main/assets/videos/full-payload-demo.mp4)

### Repo layout & quick run

```
CASTLE_ASSESSMENT_2026_10_26.md   the full writeup (§4b = deobfuscation)
CASTLE_XCOM_PRODUCTION_2026_11_02.md  production x.com tamper + cipher reversal
scripts/castle-visual.mjs         HEADED demo (token + deobfuscation panels)
scripts/castle-probe.mjs          token minting + device id + network proof
scripts/castle-token-re*.mjs      byte-boundary hooks (btoa/JSON/subtle)
scripts/castle-cs.mjs             string-table decode capture
scripts/castle-cipher.mjs         tt()/tv() cipher + self-tests
scripts/castle-tt-instrument.mjs  per-field plaintext capture at tt() boundary
scripts/decrypt.mjs               decrypt a captured token → plaintext TLV
scripts/xcom/castle-cipher.mjs    x.com cipher implementation
scripts/xcom/decrypt.mjs          x.com token decryptor
scripts/xcom/tamper.mjs           live 13-signal tamper harness
artifacts/pool.txt                the 58,809-char identifier pool
artifacts/castle-ids.json         1,612 decoded identifiers
artifacts/cs-captures.json        string-table (arg → decoded)
artifacts/castle-strings.json     recovered string schema
artifacts/castle-pool.js          instrumented bundle
artifacts/X.Castle.md             full x.com archive writeup
artifacts/xcom/tamper.json        tamper run output
screenshots/                      castle-full.png, castle-view.png
```

```bash
npm install                       # playwright
node scripts/castle-visual.mjs    # headed demo (close window to exit)
```

### Markdown writeups in this repo

- [`CASTLE
_ASSESSMENT_2026_10_26.md`](CASTLE_ASSESSMENT_2026_10_26.md) — vanilla SDK assessment; §4b is the deobfuscation pass that recovered the checksum.
- [`CASTLE_XCOM_PRODUCTION_2026_11_02.md`](CASTLE_XCOM_PRODUCTION_2026_11_02.md) — production x.com deployment: live tamper + token cipher reversed.
- [`artifacts/X.Castle.md`](artifacts/X.Castle.md) — full archive writeup of the x.com dissection.

---

## Honest Boundaries

- **Inner per-field cipher not reversed** — the embedded base64 chunks in the aggregate use a different bit-mix (`f4/tN/lb/lM`) than `tt()`; their inverses likely also sit in the bundle as string-deobfuscators (~1–2 days to extract).
- **No undetectable token forgery.** Castle correlates session-activity accumulation across fires, and the customer-backend relay gives Castle server-side IP/TLS/header visibility the client can't influence. A forged token that doesn't match the live HTTP context fails.
- **The content we show is still honestly a bot** unless canvas / `performance.now()` / `__cuid` are also spoofed, and **no `mousemove`/keyboard shaping** — the session-activity accumulator channel is untouched.
- **No backend Risk call / verdict requested.** Server-side behavior is inferred from docs + the public bypass tools; `/v1/filter` risk score needs the merchant secret key.
- Vanilla runs used X/Twitter's public `pk` with **local fulfillment** — nothing reached Castle. The byte-level token layout / final obfuscation constants were not exhaustively re-derived (a further pass on the `Nx`/`TM`/`mM` constants is possible).

---

## Interview Line

> *"Castle is the most heavily obfuscated client I've seen — self-referential string pool, numeric-keyed constant tables, ROT13 workers with anti-debug — but the request token is minted entirely client-side with no server interaction, and its signature is a binary-tree checksum whose constants ship in the SDK. On the production x.com build they even ship the inverse cipher in the same bundle, so the token decrypts byte-for-byte and 13 spoofed signals landed in a valid, submitted token. Public tools already mint valid tokens headlessly from the publishable key. So the client proves nothing about honesty; the protection is their server-side risk scoring."*
