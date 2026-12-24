# crypto-lab-opaque-gate

## What It Is

A browser-based educational demo of **OPAQUE** (RFC 9807, July 2025) — an Augmented Password-Authenticated Key Exchange (aPAKE) whose protocol messages do not reveal the password to the server. This demo simulates both sides in one browser.

It opens with a one-screen **map of the whole protocol** (`password → OPRF output → randomized_password → envelope → keys → 3DH → session`, each stage clickable to jump to the exhibit that runs it) so a newcomer meets the three stacked primitives in dependency order before diving into any one of them.

In the **Challenge**, students write an offline dictionary attack on a stolen OPAQUE record in Python. In the first exercise the user's OPRF key was stolen too. In the second exercise it was not, and only a blind guess is left.

It is a practically relevant password-authentication design for reducing the value of password databases after compromise:

- **Registration**: Client derives credentials from the password-assisted OPRF and authenticates them with an HMAC. In internal mode, the server stores an envelope containing only a nonce and HMAC tag, plus the OPRF evaluation key and client's public key. Zero password bytes and no envelope ciphertext.

- **Login**: Client blinds the password with a random factor. Server evaluates it with a secret key (only known to the server). Client unblinds the result, re-derives its credentials, and authenticates the envelope's HMAC tag. Server never sees the unblinded value or the password.

- **Mutual Authentication & Forward Secrecy**: Three Diffie-Hellman operations provide mutual proof that both client and server hold the right long-term keys. One of the three mixes a fresh ephemeral from each side, which is what gives *forward secrecy*: because those ephemeral private keys are discarded when the handshake ends, later compromise of the long-term keys (or of the password, or of the server record) does not let an attacker recompute the session keys of past logins it recorded off the wire.

**Key property**: If the server database is breached:
- Attacker has an authenticated envelope (nonce + HMAC tag, no ciphertext) + OPRF key
- Offline dictionary attack _is_ possible, but each guess costs one OPRF evaluation plus one run of the key-stretching function. Exhibit 4 measures that rate in your own browser rather than quoting a figure; this build uses scrypt N=2^15, r=8, which is memory-hard in a way bcrypt is not, so the two are not interchangeable cost units.
- No plaintext password or conventional password hash is exposed; a secret OPRF
  key makes a precomputed table unavailable before compromise and scopes later
  guesses to that credential.
- OPAQUE resists the pre-computation attack defined by RFC 9807, but it does not
  make the stolen record useless: after the record and OPRF key leak, an attacker
  can make a fresh, per-user offline dictionary attack.

## When to Use It

- Replacing bcrypt+TLS password authentication in applications where database breaches are a concern
- Patron portal authentication in library systems (ILS, self-checkout, staff login)
- Understanding why current password hashing (even modern schemes) still exposes credentials to offline attacks
- Systems that should keep plaintext passwords and reusable password hashes out
  of the server while forcing a database attacker to begin per-user guessing
  after compromise; OPAQUE does not eliminate weak-password recovery
- Do NOT deploy this in production — it is a teaching demo with both client and server simulated in one browser; use a vetted PAKE library in real systems.

## Live Demo

**[systemslibrarian.github.io/crypto-lab-opaque-gate](https://systemslibrarian.github.io/crypto-lab-opaque-gate/)**

The demo simulates both client and server in one browser. It opens with a clickable **map of the whole protocol**, then five interactive exhibits: why plaintext and salted-hash password auth is broken (grounded in your own registered envelope), a live obliviousness demo where re-running the OPRF with a fresh blinding factor changes the wire value but not the recovered secret, a *stepped* KE1 → KE2 → KE3 login handshake you walk one message at a time — with cards that cross the CLIENT ↔ SERVER gap, tappable definitions on the jargon in each byte-grid label, a wrong-password path where credential-response or envelope validation fails, and — on success — a **drawn 3DH diagram** (four keypairs, three labeled pairings feeding one session key) plus a *poke-the-forward-secrecy* button, a server-breach simulation that attacks your real envelope and measures the offline-guess cost live from the browser's actual scrypt, and a tour of the publication and adjacent systems.

## What Can Go Wrong

- **Validated, but not audited.** Every named intermediate and output matches the CFRG `vectors.json` for P256-SHA256 byte-for-byte (`tests/test-vectors.test.ts` — 16 checks against a Real vector plus 1 against a Fake-login vector), and the spec-derived protocol properties pass (`tests/verify.test.ts` — 12 checks). These run under `npm test` (vitest) and are enforced in CI on every push, so a regression in any derivation fails the build. That's strong evidence each derivation matches RFC 9807, but it isn't a substitute for the testing, fuzzing, constant-time review, and side-channel analysis a production deployment needs. Use a vetted PAKE library in real systems.
- **Offline attack surface with OPRF key compromise.** If an attacker gets the server's OPRF key and credential record for a user, they can try offline password guesses. Each guess costs one OPRF evaluation plus one `stretch()` (scrypt N=2^15 here; Exhibit 4 times real guesses in your browser instead of quoting a production rate). OPAQUE's advantage is resistance to work done before compromise, not immunity afterward: the unpredictable key prevents reusable advance tables, while the password's entropy and KSF cost govern post-compromise guessing.
- **Registration requires a server-authenticated channel with confidentiality and integrity.** OPAQUE doesn't bootstrap trust from nothing. RFC 9807 §3.2 permits physical, out-of-band, PKI-based, and other channels with those properties; authenticated TLS is one common deployment choice, not the protocol's only trust mechanism. Subsequent logins are password-only. Real deployments may layer additional factors on top.
- **No backend in this demo.** All crypto runs client-side; both "sides" are simulated in the same browser. Real deployments need a server to store registration records, perform OPRF evaluations (server's OPRF key never leaves), enforce rate limits to slow online attacks, and possibly use an HSM to protect OPRF keys.
- **Only the P256-SHA256 suite is validated.** The CFRG publishes vectors for ristretto255-SHA512 as well; supporting them requires generalizing this codebase across OPRF groups. The framework in `tests/test-vectors.test.ts` is ready for them.

## Publication and Adjacent Systems

- **[RFC 9807](https://www.rfc-editor.org/rfc/rfc9807.html)** was published by the IRTF Crypto Forum Research Group in July 2025 as an Informational RFC, not an Internet Standards Track specification. Authors: Daniel Bourdrez, Hugo Krawczyk (AWS), Kevin Lewi (Meta), and Christopher Wood (Cloudflare). The underlying OPAQUE construction is due to Jarecki, Krawczyk and Xu (EUROCRYPT 2018).
- **[WhatsApp](https://www.whatsapp.com/security/WhatsApp_Security_Encrypted_Backups_Whitepaper.pdf)** (2021+): End-to-End Encrypted Backups gate the backup key behind a user password and an HSM-based Backup Key Vault, and WhatsApp's own white paper *Security of End-to-End Encrypted Backups* (first published 10 September 2021) names the protocol: "At the heart of the key K registration and an ability to later securely retrieve K is the OPAQUE protocol." Key retrieval is "an OPAQUE login operation". This is a confirmed, documented OPAQUE deployment. (Meta's [launch engineering post](https://engineering.fb.com/2021/09/10/security/whatsapp-e2ee-backups/) describes the design without naming OPAQUE; the white paper it points to does.)
- **[Cloudflare](https://blog.cloudflare.com/opaque-oblivious-passwords/)**: Published OPAQUE research and a public proof-of-concept demo. It is not evidence of a shipped production login path.
- **[Apple Private Cloud Compute](https://security.apple.com/documentation/private-cloud-compute/nontargetability)**: A neighbour rather than an example — PCC authorizes requests with single-use RSA Blind Signatures, not an OPRF.
- **[1Password](https://1password.com/files/1Password-White-Paper.pdf)**: An
  adjacent PAKE deployment, not an OPAQUE deployment. Its published security
  design uses SRP for password-and-Secret-Key account authentication, and it
  [documents CPace](https://1password.com/blog/unlock-sso-deep-dive) for an SSO
  device-enrollment flow.

**Standards reviewed 15 November 2026:** the WhatsApp entry above was corrected from "adjacent rather than a confirmed deployment" to a confirmed deployment after reading WhatsApp's white paper directly rather than Meta's engineering post. Version 1 (10 September 2021, [archived copy](https://web.archive.org/web/20211006120849id_/https://www.whatsapp.com/security/WhatsApp_Security_Encrypted_Backups_Whitepaper.pdf)) and Version 3 (updated 8 October 2026, the link above) both name OPAQUE for Backup Key Vault registration and key retrieval; Version 3's resources list cites RFC 9807 and Meta's open-source `opaque-ke` library.

## How to Run Locally

```bash
git clone https://github.com/systemslibrarian/crypto-lab-opaque-gate
cd crypto-lab-opaque-gate
npm install
npm run dev
```

## Stack

- **Vite** + TypeScript (strict mode)
- **[@noble/curves](https://github.com/paulmillr/noble-curves)** for the
  P-256 ECC and the RFC 9497 OPRF
- **[@noble/hashes](https://github.com/paulmillr/noble-hashes)** for HKDF,
  HMAC, and scrypt
- **WebCrypto** for randomness (`crypto.getRandomValues`)
- **Vanilla CSS**
- Deployable to **GitHub Pages** (no backend)
- Mobile-first, responsive layout
- Automated WCAG 2.1 A/AA checks across exercised states (not a claim of full
  conformance or a substitute for manual assistive-technology testing)

## How OPAQUE Works

### Component 1: OPRF (Oblivious Pseudorandom Function)

The server has a secret key **k**. The client has a password **pwd**. An OPRF computes F(k, pwd) such that:

1. **Client blinds**: Generate random factor _r_, send blinded(pwd) to server
2. **Server evaluates**: Compute evaluated = F(k, blinded), send back
3. **Client unblinds**: Compute rwd = F(k, pwd) without ever learning k or sending pwd

The server sees only _blinded_ values. The client computes the raw OPRF output, then derives RFC 9807's `randomized_password` from it and the key-stretching output.

**Implementation**: real RFC 9497 OPRF on NIST P-256 with hash-to-curve
(SSWU map), via `@noble/curves`. The blind, evaluate, and unblind steps
use scalar multiplication on the curve — not HKDF stand-ins. The final
`oprf_output` is `Hash(I2OSP(len(input),2) || input || I2OSP(len(N),2) || N || "Finalize")`
where `N = r⁻¹·evaluated` (RFC 9497 §3.3.1).

### Component 2: Credential Envelope (RFC 9807 §4, internal mode)

The client's long-term private key is _not_ encrypted — it's *derived*
from the OPRF output. The envelope has two fields: a random nonce and an
authentication tag that protects the nonce and cleartext credentials.

```
oprf_output      = OPRF.Finalize(password, blind, evaluated)
randomized_pwd   = HKDF-Extract("", oprf_output || stretch(oprf_output))
envelope_nonce   = random(32)

seed             = HKDF-Expand(randomized_pwd, envelope_nonce || "PrivateKey", 32)
(client_sk, pk)  = DeriveAuthKeyPair(seed)
auth_key         = HKDF-Expand(randomized_pwd, envelope_nonce || "AuthKey", 32)
export_key       = HKDF-Expand(randomized_pwd, envelope_nonce || "ExportKey", 32)
masking_key      = HKDF-Expand(randomized_pwd, "MaskingKey", 32)

envelope         = envelope_nonce || HMAC(auth_key, envelope_nonce || cleartext_creds)
```

An ordinary login reuses the stored envelope nonce and the same OPRF
configuration, so the same password re-derives the same `client_sk` and
validates the stored authentication tag. A fresh enrollment samples a fresh
envelope nonce and can therefore derive fresh client credential material and a
fresh tag even for the same password. Wrong password (or tampered envelope) →
tag mismatch on recovery. The `stretch` step (scrypt N=2^15 by default) is what makes
each guess in an offline attack expensive.

Server stores: `{credential_identifier, client_public_key, masking_key, envelope, oprf_key}`.
There is no plaintext password or conventional password hash in that record,
but the record plus OPRF key is still a verifier for a per-user offline attack
after compromise.

### Component 3: 3DH AKE (RFC 9807 §6, internal mode)

After OPRF unblinding and envelope recovery, both sides compute three
Diffie-Hellman shared secrets:

```
dh1 = DH(client_eph_sk, server_eph_pk)     [ephemeral × ephemeral — fresh-fresh]
dh2 = DH(client_eph_sk, server_static_pk)  [ephemeral × static    — fresh-server]
dh3 = DH(client_static_sk, server_eph_pk)  [static × ephemeral    — client-fresh]
```

These feed an HKDF-based key schedule that derives separate keys for
each direction:

```
prk              = HKDF-Extract("", dh1 || dh2 || dh3)
handshake_secret = Derive-Secret(prk, "HandshakeSecret", H(preamble))
session_key      = Derive-Secret(prk, "SessionKey",      H(preamble))
km2              = Expand-Label(handshake_secret, "ServerMAC", "", 32)
km3              = Expand-Label(handshake_secret, "ClientMAC", "", 32)

server_mac       = HMAC(km2, H(preamble))
client_mac       = HMAC(km3, H(preamble || server_mac))
```

- **dh1** provides "fresh × fresh" forward secrecy.
- **dh2 + dh3** mix in long-term keys, giving mutual authentication.
- The preamble commits to context, identities, KE1, the credential
  response, and the server's keyshare — any byte modified by an attacker
  changes `H(preamble)` and breaks both MACs.

## Library Patron Context

Current library systems send patron passwords to ILS servers (or store hashes):

```
Patron enters password → TLS → ILS server hashes and compares → database
```

Risk: ILS database breach → patron passwords (or hashes) leaked → credential stuffing, reuse attacks

OPAQUE deployment would mean:

```
Patron enters password (never leaves device) →
  Blind with OPRF →
  Server evaluates (returns the masked credential response) →
  Patron unmasks it, verifies the envelope tag, and re-derives credentials locally →
  3DH session established

Breach: Authenticated envelope (nonce + HMAC tag) + OPRF key
Auth failure: Attacker cannot forge login without correct password
```

**Practical path**: SirsiDynix Symphony, Innovative Interfaces Polaris, and EBSCO Discovery Service could integrate OPAQUE. That would require vendor design, implementation and review; RFC 9807 is a published CFRG Informational specification, not a deployment certification.

## Exhibit Tour

The demo opens with a **Start Here** map of the whole protocol — `password → OPRF output → randomized_password → envelope → keys → 3DH → session` laid out top to bottom, with the three operations (OPRF, envelope, 3DH) boxed and clickable to jump straight to the exhibit that runs each one. It states the OPRF's purpose up front, before the mechanics, so the primitives are met in dependency order. Below it are five interactive exhibits:

1. **Why Current Password Auth Is Broken**: Compare plaintext, salted-hash, and OPAQUE breach outcomes. Once you register in Exhibit 3, the OPAQUE row shows *your own* stored envelope bytes — the exact record the server holds — rather than a canned string.

2. **The OPRF**: Leads with a plain statement of *what this stage is for*, then a one-picture "locked box" primer plus a live obliviousness demo. Press **Run OPRF**, then **Run again (fresh r)**, and watch side-by-side runs: the blinding factor `r` and the on-the-wire **Blind** change every time (changed bytes highlighted), while the recovered raw OPRF output stays byte-for-byte identical (also highlighted) — so the server gets fresh noise it cannot directly correlate, yet the client recovers the same output. Expand-on-demand definitions distinguish that raw output from RFC 9807's derived `randomized_password`.

3. **Registration and the Login Handshake**: Registration shows the client handing the server only a public key, masking key, and envelope (no password, no conventional password hash). Login is **stepped**: walk KE1 → KE2 → KE3 one message at a time as each card animates *across* the gap from the sending column to the receiving one, listing what it carries *and what it never carries*. Jargon in the byte-grid labels (`masked_response`, `evaluated_message`, `keyshare`, `preamble`, …) is **tappable** — click a term for an inline definition at the point of confusion. A **wrong-password** checkbox lets you watch credential-response validation or envelope authentication abort the handshake at KE3 with the specific broken step named. On a successful login the exhibit **draws the 3DH**: the client and server static + ephemeral keypairs as four labeled dots, the three DH pairings as connecting lines (each labeled with what it buys — `dh1` = forward secrecy, `dh2`/`dh3` = mutual auth) feeding one session-key box, with the real shared-secret bytes shown. A **"Leak the session key and run the attack"** button then turns the forward-secrecy claim into an experiment rather than a paragraph: it runs a *second* complete login, seals traffic under each session key with AES-256-GCM, hands a simulated attacker the leaked session key **and** both long-term secret keys **and** the recorded transcript, and reports which tags actually verified. The attacker rebuilds `dh2` and `dh3` byte-for-byte and still cannot open the second session, because `dh1` needed two ephemeral private keys that no longer exist. The same key schedule is then re-run over a static-only ikm (`DH(client_static, server_static)`, no ephemeral term) and the same attacker decrypts both sessions — the negative case, measured rather than described.

4. **Server Breach Simulation**: Actually runs four attacks against the envelope you registered in Exhibit 3 and prints what happened, not a canned verdict. Attack 1 calls `recover()` with a random `randomized_password` and shows the thrown authentication error. Attack 2 is a real offline dictionary attack: several wrong candidates plus the true password, each taken all the way through OPRF evaluation, `randomized_password` derivation and `recover()`, with the wall-clock per-guess rate measured from those guesses. Attack 3 evaluates the same password under two different per-user OPRF keys and compares the outputs. Attack 4 forges a KE2 from the stolen record with an attacker-generated server keypair and hands it to the real `clientLoginStep3`. Each verdict is derived from the outcome, so a broken build would report a successful attack.

5. **Published and Adjacent Systems**: RFC 9807, WhatsApp, Cloudflare, Apple, and 1Password are labeled according to what their public material actually establishes. The exhibit then applies OPAQUE's security properties and residual offline-guessing risk to library patron privacy.

After the exhibits comes the **Challenge**: write Attack 2 of Exhibit 4 yourself in Python, measure how often it works over fresh games, and find out what changes when the OPRF key was not stolen.

## Challenge: Find a Password in a Stolen Record

The [Challenge panel](https://systemslibrarian.github.io/crypto-lab-opaque-gate/#challenge) lets
students write and run Python in the page. It has two exercises, both at advanced level.

| Exercise | What the program receives | What it must return |
| --- | --- | --- |
| With the OPRF key | the user's record (user name, public key, masking key, envelope, OPRF key), the server's public key and the word list | the user's password as text |
| Without the OPRF key | the same values, but the OPRF key is missing (`None`) | the user's password as text |

Every game registers a new invented user with the lab's own `register()`. The password is one of the 50
words in [`python/wordlist.txt`](python/wordlist.txt), and each word is equally likely. A game is won only
when the returned password logs in as this user: the lab's own client and server run one complete
login (KE1, KE2, KE3) with it.

The Python in the page has no P-256, so the program asks `oracle.oprf(key, words)` for the OPRF outputs. This
helper only does the arithmetic with the key that the program sends. It is not the server, and it does not know
the user's key. One call takes up to 50 words, and one game allows 100 words in total. The page counts
them. The game uses no key stretching (`stretchIdentity`, as the RFC 9807 test vectors do), because 50
guesses with scrypt would not fit into the 4 seconds of one game.

The page counts wins over 10 to 100 fresh games and shows the success rate with a 95%
interval. Predicted results, which the browser tests check:

- With the OPRF key, the worked solution wins every game and needs 50 OPRF evaluations.
- The same program with a random key in place of the stolen key wins none, because no word fits the record.
- Without the OPRF key, the best possible program guesses one word. It wins 1 game out of 50 on average, 2%.
- The starters win none.

An exception, a wrong return type or a timeout stops the run as an error and is never counted as
a win. The result is about this lab's server and its word list. It does not say how safe a real
password is.

The rules of the game are in `src/challenge/offline-guessing.ts`. Python runs in the browser with
Pyodide, which is served from this site and is loaded only when you first run a program.

**Python kit.** The panel links to `opaque-gate-python-kit.zip`, which plays the same games on your
own computer. It needs Python 3.10 or newer and nothing else. Its source is in
[`python/`](python/), with its own [README](python/README.md).

## No Math.random()

All randomness uses `crypto.getRandomValues()`. No `Math.random()` anywhere in the codebase.

```bash
grep -r "Math.random" src/
# Output: (empty)
```

## Build & Run

```bash
npm install
npm run build        # TypeScript strict, zero errors
npm run dev          # Local development server
npm test             # Python kit tests, then RFC 9807 KATs, protocol properties and Challenge rules (vitest)
npm run test:a11y    # all browser tests: axe-core WCAG A/AA gate, claims and Challenge (Playwright)
npm run test:challenge-mutations  # proves that the Challenge tests notice a broken rule
```

The built output is in `dist/` — ready to deploy to GitHub Pages.

- **36 unit tests**, 13 of them for the Challenge.
- **24 tests for the Python kit**, which has its own separate Python version of the OPRF and of the
  record.
- **23 browser tests**. They run real Python in the page, and they check the panel after a finished
  run and after an error for accessibility problems.
- **72 deliberate mistakes** in the rules of the Challenge, applied one at a time. Each one
  changes the production build and makes a named test fail. The measured hashes are in
  `mutation-evidence-challenge.json`.

`python/fixtures/offline-guessing.json` holds the outputs, records and verdicts that the page and the kit
must both reproduce. It contains published values from RFC 9497 and RFC 9807. The example game was made
with another OPRF library and the OpenSSL command line, not with this lab's code. A table of unusual
calls and answers, written by hand from the rules, makes sure that the page and the kit decide them
alike.

## Code Architecture

```
src/
  oprf.ts          — RFC 9497 OPRF wrapper (@noble/curves) + demo wrappers
  kdf.ts           — HKDF, Expand-Label, Derive-Secret, DeriveKeyPair,
                     stretch (scrypt + identity), dh()
  envelope.ts      — RFC 9807 §4 Store / Recover, register()
  ake.ts           — RFC 9807 §6 KE1 / KE2 / KE3, masked credential
                     response, full key schedule
  main.ts          — UI: five interactive exhibits
  student-challenge.ts          — text and settings of the Challenge panel
  challenge/offline-guessing.ts — the Challenge game and its win rule
  style.css        — Dark theme, responsive, accessible

tests/                        (run by `npm test`, never shipped in the bundle)
  verify.test.ts       — protocol-property tests (round-trip, tampering, FS)
  test-vectors.test.ts — RFC 9807 §C P256-SHA256 vector validation
                         (Real + Fake-login)
  offline-guessing.test.ts — rules, limits and verdicts of the Challenge

python/                       (the take-home Python kit, with its own tests)
```

## Security Considerations

- **Password strength**: OPAQUE does not remove password guessing. After the
  credential record and OPRF key are compromised, weak passwords can be
  recovered with a per-user offline attack; unlike an ordinary public salt,
  the secret OPRF key prevents an attacker from preparing that mapping in
  advance.
- **OPRF key protection**: Server OPRF key (k) must be protected. If leaked, offline attacks become practical. Use HSM or key management service in production.
- **TLS**: All communication should still be over TLS (OPAQUE is not a replacement for transport security).
- **Rate limiting**: Server-side limits slow online guesses and OPRF-oracle
  abuse. They cannot throttle an attacker making offline guesses from a stolen
  credential record and OPRF key.
- **Session keys and erasure**: Each login derives a new session key. Forward
  secrecy depends on erasing the ephemeral private keys; compromise of one
  session key does not by itself expose a different session.

## Automated WCAG 2.1 A/AA Checks

- Keyboard navigation (all buttons, inputs, tabs focusable)
- Programmatic labels on inputs and byte-grid regions
- `role="alert"` on errors
- Dark-theme contrast checks across the driven application states
- Reduced-motion and 380px reflow checks
- Focus outlines on all interactive elements

These automated gates cover the states they drive; they are not a full WCAG
conformance audit or manual assistive-technology evaluation.

## Repository Description (GitHub)

Browser-based OPAQUE aPAKE demo (RFC 9807, July 2025). Real RFC 9497
OPRF on P-256 via `@noble/curves`. RFC 9807-compliant envelope (HMAC
tag + derived static key, no AES), full 3DH key schedule with separate
MAC keys per direction. Validated byte-for-byte against the CFRG
P256-SHA256 test vectors (Real and Fake-login). Protocol messages do not reveal
the password to the server; this teaching app simulates both sides in one browser.

## Topics

`cryptography` `pake` `opaque` `password-authentication` `oprf` `authenticated-key-exchange` `3dh` `forward-secrecy` `browser-demo` `educational` `typescript` `vite` `rfc9807` `library-auth` `patron-privacy`

---

*Part of the [Crypto Lab](https://crypto-lab.systemslibrarian.dev/) suite.*

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*

## Further reading

<!-- BEGIN GENERATED FURTHER READING -->

The research papers and specifications behind this lab: where each construction comes from, the attacks and analyses that test it, and the standards it follows. Each note says what that source adds to this lab.

- **Original OPAQUE paper.** S. Jarecki, H. Krawczyk, J. Xu. OPAQUE: An Asymmetric PAKE Protocol Secure Against Pre-computation Attacks. Advances in Cryptology – EUROCRYPT 2018, pp. 456–486, Springer, 2018. [doi:10.1007/978-3-319-78372-7_15](https://doi.org/10.1007/978-3-319-78372-7_15). The paper behind RFC 9807: it introduces OPAQUE as an asymmetric PAKE secure against pre-computation attacks, the property that Exhibit 1 describes and Attack 3 of Exhibit 4 tests with the per-user OPRF key.
- **OPAQUE specification.** D. Bourdrez, H. Krawczyk, K. Lewi, C. A. Wood. The OPAQUE Augmented Password-Authenticated Key Exchange (aPAKE) Protocol. RFC 9807, 2025. [doi:10.17487/RFC9807](https://doi.org/10.17487/RFC9807). The defining protocol specification for the augmented password-authenticated key exchange.
- **OPRF primitive.** A. Davidson, A. Faz-Hernandez, N. Sullivan, C. A. Wood. Oblivious Pseudorandom Functions (OPRFs) Using Prime-Order Groups. RFC 9497, 2023. [doi:10.17487/RFC9497](https://doi.org/10.17487/RFC9497). The prime-order-group OPRF specification used by OPAQUE.
- **Time-memory trade-off attack with precomputed tables.** P. Oechslin. Making a Faster Cryptanalytic Time-Memory Trade-Off. Advances in Cryptology – CRYPTO 2003, pp. 617–630, Springer, 2003. [doi:10.1007/978-3-540-45146-4_36](https://doi.org/10.1007/978-3-540-45146-4_36). Improves Hellman’s time-memory trade-off, in which data precomputed once makes later cryptanalysis fast: with 1.4 GB of tables it cracks 99.9% of alphanumerical Windows password hashes in 13.6 seconds; Attack 3 of Exhibit 4 shows why such a table does not carry over between OPAQUE users with different OPRF keys, and why none can be built before a key is stolen.
- **Offline and online guessing of real passwords.** J. Bonneau. The Science of Guessing: Analyzing an Anonymized Corpus of 70 Million Passwords. 2012 IEEE Symposium on Security and Privacy, pp. 538–552, IEEE, 2012. [doi:10.1109/sp.2012.49](https://doi.org/10.1109/sp.2012.49). Measures the guessing difficulty of almost 70 million Yahoo! passwords and estimates fewer than 10 bits of security against an online trawling attack and about 20 bits against an optimal offline dictionary attack; the Challenge plays both cases on a list of 50 equally likely words rather than real users’ choices: an offline dictionary attack with the stolen OPRF key, and without it a single guess, like one online login attempt.
- **Cache-timing password recovery from SRP implementations.** D. De Almeida Braga, P.-A. Fouque, M. Sabt. PARASITE: PAssword Recovery Attack against Srp Implementations in ThE wild. Proceedings of the 2021 ACM SIGSAC Conference on Computer and Communications Security (CCS ’21), pp. 2497–2512, ACM, 2021. [doi:10.1145/3460120.3484563](https://doi.org/10.1145/3460120.3484563). Shows that the SRP code in OpenSSL calls a non-constant-time modular exponentiation that leaks information about the password to a single Flush+Reload cache-timing trace, enough to run an offline dictionary attack; SRP is the password protocol that Exhibit 5 lists for 1Password, and the attack shows how an implementation, not the protocol, can give an attacker the offline guesses of Exhibit 4.
- **HKDF for the teaching KEM–DEM wrapper.** H. Krawczyk, P. Eronen. HMAC-based Extract-and-Expand Key Derivation Function (HKDF). RFC 5869, RFC Editor, 2010. [doi:10.17487/RFC5869](https://doi.org/10.17487/RFC5869). The extract-and-expand KDF specification for the OPAQUE key schedule. RFC 9807 separately defines the exact labels, contexts and protocol composition used around it.
- **HMAC authentication construction.** H. Krawczyk, M. Bellare, R. Canetti. HMAC: Keyed-Hashing for Message Authentication. RFC 2104, RFC Editor, 1997. [doi:10.17487/RFC2104](https://doi.org/10.17487/RFC2104). The HMAC construction underlying envelope authentication and keyed authentication calculations. The OPAQUE profile chooses its hash and encodings; the historical examples in this RFC do not replace that profile.

<!-- END GENERATED FURTHER READING -->

The page and this list share `src/reading.json`, and Related demos below comes from `src/related.json`. Run `npm run reading:write` in the application directory after editing either; the build runs `npm run reading:check`. [The verification record](docs/doi-verification.json) records bibliographic metadata and editions. Existing cryptographic code and dated research claims are unchanged.

## Related demos

<!-- BEGIN GENERATED RELATED DEMOS -->

- [WebAuthn](https://systemslibrarian.github.io/crypto-lab-webauthn/)
- [X3DH Wire](https://systemslibrarian.github.io/crypto-lab-x3dh-wire/)
- [PSI Gate](https://systemslibrarian.github.io/crypto-lab-psi-gate/)
- [Noise Pipe](https://systemslibrarian.github.io/crypto-lab-noise-pipe/)

<!-- END GENERATED RELATED DEMOS -->
