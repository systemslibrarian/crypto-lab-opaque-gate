/**
 * OPAQUE aPAKE Demo — Five Exhibits
 *
 * Exhibit 1: Why Current Password Auth Is Broken
 * Exhibit 2: The OPRF — Blinding the Password (obliviousness, live)
 * Exhibit 3: Registration and the stepped KE1 → KE2 → KE3 login handshake
 * Exhibit 4: Server Breach Simulation (grounded in the user's own envelope)
 * Exhibit 5: Published and Adjacent Systems plus Library Context
 *
 * The cryptography under every exhibit is the real RFC 9807 / RFC 9497
 * implementation from src/oprf.ts, src/envelope.ts, src/ake.ts, src/kdf.ts —
 * KAT-verified for the exercised P256-SHA256 paths. The exhibits only
 * *visualize* it; they never fake, stub, or weaken a value.
 */

import { p256 } from '@noble/curves/nist.js';
import {
  generateOprfKey,
  oprfClientBlind,
  oprfServerEvaluate,
  oprfClientUnblind,
  oprfBlind,
  oprfBlindEvaluate,
  oprfFinalize
} from './oprf';
import { ENVELOPE_FORMAT, register, recover, RegistrationRecord } from './envelope';
import {
  stretchScrypt,
  deriveRandomizedPassword,
  aeadSeal,
  aeadOpen,
  concat,
  dh
} from './kdf';
import {
  clientLoginStep1,
  serverLoginStep2,
  clientLoginStep3,
  serverFinalize,
  keySchedule,
  AKEMessage1,
  AKEMessage2,
  AKEMessage3,
  ClientState,
  ServerState,
  ThreeDHTrace
} from './ake';
import { mountOpaqueChallenge } from './student-challenge';

// ============================================================
// Utility Functions
// ============================================================

/** Full lowercase hex of a byte array (no truncation). */
function hex(bytes: Uint8Array): string {
  return Array.from(bytes)
    .map(b => b.toString(16).padStart(2, '0'))
    .join('');
}

/** Truncated hex for compact display (first `bytesShown` bytes + ellipsis). */
function bytesToHex(bytes: Uint8Array, bytesShown = 16): string {
  const full = hex(bytes);
  return bytes.byteLength > bytesShown ? full.substring(0, bytesShown * 2) + '…' : full;
}

let exhibitIdCounter = 0;
function createContainer(title: string): HTMLElement {
  const section = document.createElement('section');
  section.className = 'exhibit';
  const headingId = `exhibit-${++exhibitIdCounter}-h`;
  section.setAttribute('aria-labelledby', headingId);
  const heading = document.createElement('h2');
  heading.id = headingId;
  heading.textContent = title;
  section.appendChild(heading);
  return section;
}

function createTwoColumn(): { container: HTMLElement; left: HTMLElement; right: HTMLElement } {
  const container = document.createElement('div');
  container.className = 'two-column';

  const left = document.createElement('div');
  left.className = 'column client-side';
  left.setAttribute('role', 'group');
  left.setAttribute('aria-label', 'Client side');
  left.innerHTML = '<h3>CLIENT</h3>';

  const right = document.createElement('div');
  right.className = 'column server-side';
  right.setAttribute('role', 'group');
  right.setAttribute('aria-label', 'Server side');
  right.innerHTML = '<h3>SERVER</h3>';

  container.appendChild(left);
  container.appendChild(right);

  return { container, left, right };
}

function createButton(label: string, onClick: () => void | Promise<void>): HTMLButtonElement {
  const button = document.createElement('button');
  button.type = 'button';
  button.textContent = label;
  button.onclick = async () => {
    button.disabled = true;
    try {
      await onClick();
    } finally {
      button.disabled = false;
    }
  };
  return button;
}

let inputIdCounter = 0;
function createLabeledInput(labelText: string, defaultValue?: string): {
  wrap: HTMLElement;
  input: HTMLInputElement;
} {
  const wrap = document.createElement('div');
  wrap.className = 'field';
  const id = `input-${++inputIdCounter}`;
  const label = document.createElement('label');
  label.setAttribute('for', id);
  label.textContent = labelText;
  const input = document.createElement('input');
  input.type = 'text';
  input.id = id;
  input.placeholder = labelText;
  input.autocomplete = 'off';
  input.autocapitalize = 'none';
  input.spellcheck = false;
  input.required = true;
  // Core protocol functions enforce the RFC byte bounds; this tighter UI cap
  // also prevents a teaching-page click from doing avoidable work on huge text.
  input.maxLength = 256;
  if (defaultValue) input.value = defaultValue;
  wrap.appendChild(label);
  wrap.appendChild(input);
  return { wrap, input };
}

/**
 * A named byte value rendered as a byte grid. Each byte is a cell so we can
 * highlight individual bytes that changed between runs. `changedMask` (same
 * length as bytes, true where the byte differs from a previous run) tints the
 * changed cells. Long values are scrollable and get the a11y region treatment.
 */
function createByteGrid(
  title: string,
  bytes: Uint8Array,
  opts: {
    variant?: 'wire' | 'secret' | 'neutral';
    changedMask?: boolean[];
    note?: string;
    maxBytes?: number;
    /** Optional trusted HTML for the label (used for inline tappable terms). */
    labelHtml?: string;
  } = {}
): HTMLElement {
  const wrap = document.createElement('div');
  wrap.className = 'bytegrid-block';

  const label = document.createElement('strong');
  label.className = 'bytegrid-label';
  if (opts.labelHtml) label.innerHTML = opts.labelHtml;
  else label.textContent = title;
  wrap.appendChild(label);

  const maxBytes = opts.maxBytes ?? 24;
  const shown = bytes.subarray(0, maxBytes);

  const grid = document.createElement('div');
  grid.className = `bytegrid bytegrid-${opts.variant ?? 'neutral'}`;
  // Scrollable region needs keyboard access + an accessible name (WCAG).
  grid.tabIndex = 0;
  grid.setAttribute('role', 'region');
  grid.setAttribute(
    'aria-label',
    `${title}: ${bytes.byteLength} bytes, hex ${hex(shown)}${
      bytes.byteLength > maxBytes ? ' (truncated)' : ''
    }`
  );

  shown.forEach((b, i) => {
    const cell = document.createElement('span');
    cell.className = 'byte-cell';
    if (opts.changedMask && opts.changedMask[i]) cell.classList.add('byte-changed');
    cell.setAttribute('aria-hidden', 'true');
    cell.textContent = b.toString(16).padStart(2, '0');
    grid.appendChild(cell);
  });
  if (bytes.byteLength > maxBytes) {
    const more = document.createElement('span');
    more.className = 'byte-more';
    more.setAttribute('aria-hidden', 'true');
    more.textContent = `+${bytes.byteLength - maxBytes}B`;
    grid.appendChild(more);
  }
  wrap.appendChild(grid);

  if (opts.note) {
    const note = document.createElement('span');
    note.className = 'bytegrid-note';
    note.textContent = opts.note;
    wrap.appendChild(note);
  }
  return wrap;
}

/** Status region — added to DOM when needed, announced to AT. */
function createStatusRegion(className: string, isError = false): HTMLElement {
  const div = document.createElement('div');
  div.className = className;
  div.setAttribute('role', isError ? 'alert' : 'status');
  div.setAttribute('aria-live', isError ? 'assertive' : 'polite');
  div.setAttribute('aria-atomic', 'true');
  return div;
}

/** Collapsible "expand for depth" block — progressive disclosure. */
function createDetails(summary: string, bodyHtml: string, className = 'primer'): HTMLElement {
  const details = document.createElement('details');
  details.className = className;
  const sum = document.createElement('summary');
  sum.textContent = summary;
  details.appendChild(sum);
  const body = document.createElement('div');
  body.className = 'details-body';
  body.innerHTML = bodyHtml;
  details.appendChild(body);
  return details;
}

// ============================================================
// Tappable jargon — inline, expand-on-click definitions
// ============================================================

/**
 * One-line definitions for the terms that show up inside byte-grid labels and
 * status text, where a newcomer can't reach the glossary. `term()` wraps a word
 * in a <button> that toggles a small popover with the definition, so the meaning
 * is available at the point of confusion. Definitions are plain text (escaped).
 */
const TERM_DEFS: Record<string, string> = {
  RWD: 'Teaching shorthand here for the raw 32-byte OPRF output recovered after unblinding. RFC 9807 next stretches that output and runs HKDF-Extract to form randomized_password; the two values are related, but not identical.',
  randomized_pwd: 'The HKDF-Extract of the raw OPRF output concatenated with its scrypt-stretched value. RFC 9807 derives the masking, authentication, export, and private-key seed material from this value.',
  'HKDF-Extract': 'The “concentrate the entropy” half of HKDF (RFC 5869): maps messy input keying material to one uniform pseudorandom key that HKDF-Expand then fans out into named keys.',
  blinded_message: 'The hashed password point multiplied by a fresh random factor r. This is what crosses the wire to the server — it looks like random noise and changes every login.',
  evaluated_message: 'The blinded point after the server multiplied it by its secret OPRF key k. Still blinded, so the server learned nothing; the client will divide out r to finish.',
  masking_nonce: 'A fresh 32-byte nonce sent inside the credential response. Together with the per-user masking_key, it derives the pad that conceals the server public key and envelope in masked_response.',
  masked_response: 'The server’s public key and the user’s envelope, XORed with a keystream derived from the per-user masking_key. Without the right password-derived randomized_password, the client cannot recover a valid response.',
  masking_key: 'A per-user key derived from randomized_password. The client re-derives it from the password on login to unmask the credential response.',
  envelope: `What the server stores per user: ${ENVELOPE_FORMAT}. The client’s long-term private key is NOT stored — it is re-derived from randomized_password every login. A wrong password fails response validation or envelope authentication.`,
  envelope_nonce: 'The random nonce inside the envelope. Combined with the auth_key it produces the HMAC tag that lets the client detect a wrong password or a tampered record.',
  keyshare: 'An ephemeral (single-use) Diffie-Hellman public key. Each side sends a fresh one per login; mixing the two ephemerals is what gives the session forward secrecy.',
  preamble: 'The handshake transcript: a byte string committing to the context, identities, and every message sent (KE1, the credential response, the server nonce and keyshare). The server MAC covers H(preamble); the client MAC uses a separate key and covers H(preamble || server_mac), so the two inputs are related but not identical.',
  'server_mac': 'A MAC the server computes over the preamble hash. The client checks it to prove it is talking to the real server (not an impostor) before revealing its own MAC.',
  'client_mac': 'A separate MAC computed with the client-direction key over H(preamble || server_mac). The server verifies it only after the client has authenticated the envelope and the server handshake MAC.',
  '3DH': 'Three Diffie-Hellman: the login mixes three DH shared secrets — ephemeral×ephemeral (forward secrecy) plus ephemeral×static and static×ephemeral (mutual authentication) — into one key schedule. Visualized at the end of a successful login.',
  session_key: 'The shared secret both sides independently arrive at after a successful 3DH handshake. Used to protect the session. With fresh randomness and erased ephemeral secrets, leaking one session key does not by itself derive another session key.',
  export_key: 'An extra key the client (only) derives from randomized_password, stable across logins. Apps can use it as application key material for client-side data that the server cannot decrypt.'
};

let termIdCounter = 0;
/**
 * Return an HTML string for a tappable term. Uses a native popover-less pattern:
 * a <button> with aria-expanded controlling a sibling definition span, wired up
 * by delegated click handling in `wireTerms`. Safe to inject via innerHTML.
 */
function termHtml(word: string, key = word): string {
  const def = TERM_DEFS[key];
  if (!def) return escapeHtml(word);
  const id = `termdef-${++termIdCounter}`;
  return (
    `<span class="jargon-wrap">` +
    `<button type="button" class="jargon" aria-expanded="false" aria-controls="${id}" ` +
    `data-term="${escapeHtml(key)}">${escapeHtml(word)}<span class="jargon-mark" aria-hidden="true">?</span></button>` +
    `<span class="jargon-def" id="${id}" role="tooltip" hidden>${escapeHtml(def)}</span>` +
    `</span>`
  );
}

/** Create a real DOM node for a tappable term (for appendChild call sites). */
function termNode(word: string, key = word): HTMLElement {
  const span = document.createElement('span');
  span.innerHTML = termHtml(word, key);
  return span.firstElementChild as HTMLElement;
}

/** Delegated toggle for all .jargon buttons under `root`. Idempotent per root. */
function wireTerms(root: HTMLElement): void {
  root.addEventListener('click', e => {
    const btn = (e.target as HTMLElement).closest('.jargon') as HTMLButtonElement | null;
    if (!btn || !root.contains(btn)) return;
    const defId = btn.getAttribute('aria-controls');
    const def = defId ? root.querySelector<HTMLElement>(`#${CSS.escape(defId)}`) : null;
    if (!def) return;
    const open = btn.getAttribute('aria-expanded') === 'true';
    // Close any other open term first (one popover at a time).
    root.querySelectorAll<HTMLButtonElement>('.jargon[aria-expanded="true"]').forEach(b => {
      if (b !== btn) {
        b.setAttribute('aria-expanded', 'false');
        const d = b.getAttribute('aria-controls');
        const el = d ? root.querySelector<HTMLElement>(`#${CSS.escape(d)}`) : null;
        if (el) el.hidden = true;
      }
    });
    btn.setAttribute('aria-expanded', String(!open));
    def.hidden = open;
  });
}

// ============================================================
// Shared registration state (Exhibits 3 → 1/4 read the user's real record)
// ============================================================

interface DemoSession {
  record: RegistrationRecord;
  serverPrivate: Uint8Array;
  serverPublic: Uint8Array;
  password: string;
  username: string;
}

let demoSession: DemoSession | null = null;
const sessionListeners: Array<(s: DemoSession | null) => void> = [];
function setDemoSession(s: DemoSession | null): void {
  demoSession = s;
  sessionListeners.forEach(fn => fn(s));
}
function onDemoSession(fn: (s: DemoSession | null) => void): void {
  sessionListeners.push(fn);
  fn(demoSession);
}

// ============================================================
// Jargon primer (progressive disclosure, before Exhibit 2)
// ============================================================

function createGlossary(): HTMLElement {
  const wrap = document.createElement('div');
  wrap.className = 'glossary';

  wrap.appendChild(
    createDetails(
      'New here? What an OPRF is, in one picture',
      `
        <p><strong>The problem.</strong> You want a server to help you turn your
        password into a strong key — but you don't want the server to ever learn
        the password, and you don't want to learn the server's secret key either.</p>
        <p><strong>The picture.</strong> Put your password in a locked box only you
        can open. Hand the box to the server. The server <em>stamps</em> the outside
        with its secret ink and hands the box back — it never saw inside. You open
        the box and read the stamp. That stamp is your key.</p>
        <ul>
          <li><strong>blind</strong> = lock the box (multiply the hashed password by
          a fresh random factor <code>r</code>, so what crosses the wire looks random)</li>
          <li><strong>evaluate</strong> = stamp the box (server multiplies by its
          secret key <code>k</code>, still blinded)</li>
          <li><strong>unblind</strong> = open the box (divide out <code>r</code> to
          get the deterministic result <code>F(k, password)</code>)</li>
        </ul>
        <p>Because <code>r</code> is fresh every time, the box on the wire looks
        different on every run — but you always read the <em>same</em> stamp back.
        That is exactly what Exhibit 2 lets you watch happen.</p>
      `,
      'primer'
    )
  );

  const defs = document.createElement('div');
  defs.className = 'glossary-defs';
  defs.appendChild(
    createDetails(
      'OPRF output and randomized_password',
      `<p>The client first recovers a 32-byte <code>oprf_output</code> after
       unblinding. It is a deterministic function of the password <em>and</em>
       the server's per-user OPRF key. RFC 9807 then stretches that value with
       scrypt and feeds both values into HKDF-Extract to form the distinct
       <code>randomized_password</code>, which derives every credential key.
       Same password + same server key produces the same values.</p>`,
      'primer small'
    )
  );
  defs.appendChild(
    createDetails(
      'Envelope',
      `<p>What the server stores per user: a random nonce plus one HMAC tag
       (<code>envelope = nonce || HMAC(auth_key, nonce || cleartext_creds)</code>).
       The client's long-term private key is <em>not</em> stored — it is re-derived
       from <code>randomized_password</code> on every login. The tag lets the client detect a wrong password
       or a tampered record: recovery recomputes the MAC and rejects on mismatch.</p>`,
      'primer small'
    )
  );
  defs.appendChild(
    createDetails(
      '3DH (three Diffie-Hellman) authenticated key exchange',
      `<p>The login handshake mixes three DH shared secrets — ephemeral×ephemeral
       (forward secrecy), ephemeral×server-static and client-static×ephemeral
       (mutual authentication) — into one HKDF key schedule. Both sides arrive at
       the same session key <em>and</em> prove they hold the right long-term keys,
       via MACs over a transcript (the "preamble") that commits to everything sent.</p>`,
      'primer small'
    )
  );
  defs.appendChild(
    createDetails(
      'aPAKE / HKDF-Extract',
      `<p><strong>aPAKE</strong> = augmented Password-Authenticated Key Exchange:
       a PAKE where the server stores a password-derived <em>verifier</em>, not the
       password, so a breach can't hand out plaintext. <strong>HKDF-Extract</strong>
       is the "concentrate the entropy" half of HKDF (RFC 5869): it maps messy input
       keying material to a uniform pseudorandom key that HKDF-Expand then fans out.</p>`,
      'primer small'
    )
  );
  wrap.appendChild(defs);
  return wrap;
}

// ============================================================
// Exhibit 0: Map of the whole protocol (overview + jump links)
// ============================================================

/**
 * A one-screen overview shown before the mechanics. It answers the question a
 * newcomer has *before* meeting the OPRF — "why does a password need to become a
 * key at all, and why can't the server just derive it?" — and lays out the whole
 * pipeline as clickable stages that jump to the exhibit that teaches each one.
 */
function createProtocolMap(): HTMLElement {
  const exhibit = createContainer('Start Here: The Whole Protocol on One Screen');

  const intro = document.createElement('p');
  intro.innerHTML = `
    OPAQUE lets you log in with a password <strong>without the server ever learning
    it</strong> — not even a crackable hash of it. To pull that off it chains three
    ideas. Here is the whole pipeline; each stage below jumps to the exhibit that
    shows it running for real. Read it top to bottom once, then dive in.
  `;
  exhibit.appendChild(intro);

  const goal = document.createElement('p');
  goal.className = 'map-goal';
  goal.innerHTML = `
    <strong>The one job:</strong> turn a weak, human password into key material
    without revealing the password to the server. Before compromise, the secret
    OPRF key also prevents an attacker from preparing password tables. A breach is
    still serious: the stolen record and key permit fresh per-user offline guesses.
  `;
  exhibit.appendChild(goal);

  interface Stage {
    kind: 'value' | 'op';
    label: string;
    sub: string;
    target?: string;
    targetLabel?: string;
  }
  const stages: Stage[] = [
    { kind: 'value', label: 'password', sub: 'weak, human, secret — never leaves the client' },
    {
      kind: 'op',
      label: 'OPRF',
      sub: 'server helps derive a key but stays blind to the password',
      target: 'exhibit-oprf',
      targetLabel: 'Exhibit 2'
    },
    { kind: 'value', label: 'oprf_output', sub: 'recovered only with a password guess' },
    {
      kind: 'op',
      label: 'envelope',
      sub: 'a stretched randomized_password authenticates the stored credential',
      target: 'exhibit-reg',
      targetLabel: 'Exhibit 3'
    },
    { kind: 'value', label: 'client keys', sub: 'long-term identity, re-derived each login' },
    {
      kind: 'op',
      label: '3DH',
      sub: 'three Diffie-Hellmans → mutual auth + forward secrecy',
      target: 'exhibit-login',
      targetLabel: 'Exhibit 3'
    },
    { kind: 'value', label: 'session key', sub: 'shared secret; the server proved its identity too' }
  ];

  const map = document.createElement('ol');
  map.className = 'protocol-map';
  map.setAttribute('aria-label', 'OPAQUE pipeline, password to session key');

  stages.forEach((st, i) => {
    const li = document.createElement('li');
    li.className = `map-stage map-${st.kind}`;

    let node: HTMLElement;
    if (st.target) {
      const a = document.createElement('a');
      a.href = `#${st.target}`;
      a.className = 'map-node map-link';
      a.innerHTML =
        `<span class="map-label">${escapeHtml(st.label)}</span>` +
        `<span class="map-sub">${escapeHtml(st.sub)}</span>` +
        `<span class="map-jump">${escapeHtml(st.targetLabel ?? '')} →</span>`;
      node = a;
    } else {
      const d = document.createElement('div');
      d.className = 'map-node';
      d.innerHTML =
        `<span class="map-label">${escapeHtml(st.label)}</span>` +
        `<span class="map-sub">${escapeHtml(st.sub)}</span>`;
      node = d;
    }
    li.appendChild(node);

    if (i < stages.length - 1) {
      const arrow = document.createElement('span');
      arrow.className = 'map-arrow';
      arrow.setAttribute('aria-hidden', 'true');
      arrow.textContent = '↓';
      li.appendChild(arrow);
    }
    map.appendChild(li);
  });
  exhibit.appendChild(map);

  const legend = document.createElement('p');
  legend.className = 'map-legend';
  legend.innerHTML = `
    <span class="map-chip map-chip-op">boxed</span> = an operation you can watch run.
    <span class="map-chip map-chip-value">plain</span> = a value it produces. The three
    boxed steps are OPAQUE’s three stacked primitives; the exhibits below take them one
    at a time, in this order.
  `;
  exhibit.appendChild(legend);

  return exhibit;
}

// ============================================================
// Exhibit 1: Why Current Password Auth Is Broken
// ============================================================

function createExhibit1(): HTMLElement {
  const exhibit = createContainer('Exhibit 1: Why Current Password Auth Is Broken');
  exhibit.id = 'exhibit-storage';

  const description = document.createElement('p');
  description.innerHTML = `
    <strong>Three ways to store a login, three breach outcomes.</strong> Imagine the
    server database just leaked. What does the attacker walk away with?
  `;
  exhibit.appendChild(description);

  const hint = document.createElement('p');
  hint.className = 'exhibit-hint';
  exhibit.appendChild(hint);

  const out = document.createElement('div');
  exhibit.appendChild(out);

  const render = () => {
    out.replaceChildren();
    const s = demoSession;

    const result = createStatusRegion('breach-result');

    // OPAQUE row uses the user's REAL stored envelope from Exhibit 3 when present.
    const envelopeHex = s ? bytesToHex(s.record.envelope, 12) : '(register in Exhibit 3 to see your own)';
    const maskingHex = s ? bytesToHex(s.record.maskingKey, 8) : '—';
    const pw = s ? s.password : 'hunter2';

    result.innerHTML = `
      <div class="breach-option breach-bad">
        <strong>1. Plaintext</strong>
        <span>Server stored the password itself.</span>
        <span class="breach-verdict">Leak = <code>${escapeHtml(pw)}</code> exposed instantly.
        <span aria-hidden="true">❌</span><span class="sr-only"> worst</span></span>
      </div>
      <div class="breach-option breach-warn">
        <strong>2. Salted hash (bcrypt / scrypt)</strong>
        <span>Server stored <code>H(salt, password)</code>. No plaintext — but the hash
        is a verifier the attacker can test offline, one guess at a time.</span>
        <span class="breach-verdict">Leak = offline dictionary attack, bounded only by the
        hash's cost. <span aria-hidden="true">⚠</span><span class="sr-only"> risky</span></span>
      </div>
      <div class="breach-option breach-good">
        <strong>3. OPAQUE</strong>
        <span>Server stored an opaque-looking authenticated <em>envelope</em> + a per-user OPRF key,
        never the password or any password hash.</span>
        <span class="breach-verdict">Your stored envelope: <code>${envelopeHex}</code>
        (masking key <code>${maskingHex}</code>). The secret OPRF key blocked advance
        tables before this breach; now that the key and record are stolen, the attacker
        can test fresh guesses one user at a time.
        <span aria-hidden="true">✓</span><span class="sr-only"> best</span></span>
      </div>
    `;
    out.appendChild(result);

    const note = document.createElement('p');
    note.className = 'ground-note';
    note.textContent = s
      ? `Grounded in your Exhibit 3 registration (user "${s.username}"): the envelope bytes above are the exact record the server holds — the same bytes Exhibit 4 attacks.`
      : 'Tip: register in Exhibit 3 first — this row then shows YOUR real stored envelope, not a canned string.';
    out.appendChild(note);
  };

  onDemoSession(() => {
    hint.textContent = demoSession
      ? 'Showing your real registered record from Exhibit 3.'
      : '';
    // Only auto-refresh if the user has already opened the breach once.
    if (out.childElementCount) render();
  });

  exhibit.appendChild(
    createButton('Simulate database breach', () => {
      render();
    })
  );

  return exhibit;
}

function escapeHtml(s: string): string {
  return s.replace(/[&<>"']/g, c =>
    ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c] as string)
  );
}

// ============================================================
// Exhibit 2: The OPRF — obliviousness, demonstrated live
// ============================================================

function createExhibit2(): HTMLElement {
  const exhibit = createContainer('Exhibit 2: The OPRF — Hiding Password from Server');
  exhibit.id = 'exhibit-oprf';

  const purpose = document.createElement('p');
  purpose.className = 'exhibit-purpose';
  purpose.innerHTML = `
    <strong>What this stage is for:</strong> turn the weak password into a pseudorandom
    <span class="tag tag-rwd">OPRF output</span> while hiding the password from the
    server. RFC 9807 then stretches that output into <code>randomized_password</code>;
    the envelope and 3DH stages build on that derived value.
  `;
  exhibit.appendChild(purpose);

  exhibit.appendChild(createGlossary());

  const intro = document.createElement('p');
  intro.innerHTML = `
    Watch the defining property of an OPRF: <strong>every run puts a different
    blinded value on the wire, while the same password and server key yield the same output.</strong> The server
    gets fresh noise each time (so it cannot link the two requests by their blinded
    values); the client always lands on the same
    <span class="tag tag-rwd">oprf_output</span>. Resistance to pre-compromise password
    tables comes separately from the server's unpredictable OPRF key.
  `;
  exhibit.appendChild(intro);

  const { wrap: pwWrap, input: pwdInput } = createLabeledInput('Password', 'library2026');
  const controls = document.createElement('div');
  controls.className = 'oprf-controls';
  controls.appendChild(pwWrap);
  exhibit.appendChild(controls);

  const legend = document.createElement('p');
  legend.className = 'legend';
  legend.innerHTML = `
    <span class="swatch swatch-wire" aria-hidden="true"></span>
    <span><span class="tag tag-wire">Blind</span> = what crosses the wire (changes every run)</span>
    &nbsp;&nbsp;
    <span class="swatch swatch-rwd" aria-hidden="true"></span>
    <span><span class="tag tag-rwd">oprf_output</span> = the client output (stable for the same password and server key)</span>
  `;
  exhibit.appendChild(legend);

  // Server key is fixed for the exhibit so OPRF-output stability is meaningful.
  const serverKey = generateOprfKey();

  const runsWrap = document.createElement('div');
  runsWrap.className = 'oprf-runs';
  exhibit.appendChild(runsWrap);

  let firstRwd: Uint8Array | null = null;
  let prevBlind: Uint8Array | null = null;
  let runCount = 0;
  let comparisonVersion = 0;

  const status = createStatusRegion('oprf-status');
  exhibit.appendChild(status);

  const clearComparison = (message: string) => {
    comparisonVersion++;
    firstRwd = null;
    prevBlind = null;
    runCount = 0;
    runsWrap.replaceChildren();
    status.textContent = message;
  };
  pwdInput.addEventListener('input', () => clearComparison('Password edited. Run the OPRF to start a new comparison.'));

  const runOnce = async () => {
    const version = comparisonVersion;
    const pwd = pwdInput.value;
    if (!pwd) {
      status.textContent = 'Enter a password to start a comparison.';
      return;
    }

    // Real RFC 9497 OPRF: fresh random blinding factor r each call.
    const { blind, blindingFactor } = await oprfClientBlind(pwd);
    const evaluated = await oprfServerEvaluate(serverKey.oprfPrivate, blind);
    const rwd = await oprfClientUnblind(pwd, evaluated, blindingFactor);

    // An edit or reset can arrive while the cryptographic operation is pending.
    if (version !== comparisonVersion) return;
    runCount += 1;

    const changedMask = prevBlind
      ? Array.from(blind).map((b, i) => b !== (prevBlind as Uint8Array)[i])
      : undefined;
    const rwdChanged = firstRwd
      ? Array.from(rwd).some((b, i) => b !== (firstRwd as Uint8Array)[i])
      : false;

    const card = document.createElement('div');
    card.className = 'oprf-run-card';

    const head = document.createElement('div');
    head.className = 'oprf-run-head';
    head.textContent = `Run ${runCount}`;
    card.appendChild(head);

    const { container, left, right } = createTwoColumn();
    card.appendChild(container);

    left.appendChild(
      createByteGrid('r — blinding factor (secret, client only)', blindingFactor, {
        variant: 'secret',
        note: 'fresh random every run'
      })
    );
    left.appendChild(
      createByteGrid('Blind → to server', blind, {
        variant: 'wire',
        changedMask,
        note:
          runCount === 1
            ? 'first wire value'
            : changedMask && changedMask.some(Boolean)
            ? 'highlighted bytes differ from the previous run'
            : 'identical to previous run'
      })
    );
    right.appendChild(
      createByteGrid('Evaluated ← to client', evaluated, {
        variant: 'wire',
        note: 'server stamped the blinded point with k'
      })
    );
    left.appendChild(
      createByteGrid('oprf_output — recovered value', rwd, {
        variant: 'secret',
        changedMask: firstRwd
          ? Array.from(rwd).map((b, i) => b !== (firstRwd as Uint8Array)[i])
          : undefined,
        note:
          runCount === 1
            ? 'baseline'
            : rwdChanged
            ? 'DIFFERS — did the password change?'
            : 'identical to Run 1 ✓'
      })
    );

    runsWrap.prepend(card);
    // Keep at most the two most recent runs so the side-by-side stays readable.
    while (runsWrap.children.length > 2) {
      runsWrap.removeChild(runsWrap.lastElementChild as Node);
    }

    if (!firstRwd) {
      firstRwd = rwd;
      status.textContent =
        'Run 1 recorded. Now press "Run again (fresh r)" and compare the two cards.';
    } else if (rwdChanged) {
      status.textContent =
        'The password changed, so the OPRF output changed. Reset and keep the password fixed to see obliviousness.';
    } else {
      status.textContent =
        'Same password: the Blind changed (fresh noise on the wire) but the OPRF output is byte-for-byte identical. The server cannot tell these two requests carried the same password.';
    }
    prevBlind = blind;
  };

  const runBtn = createButton('Run OPRF', () => runOnce());
  const againBtn = createButton('Run again (fresh r)', () => runOnce());
  const resetBtn = createButton('Reset', () => clearComparison(''));
  resetBtn.classList.add('btn-secondary');

  const btnRow = document.createElement('div');
  btnRow.className = 'btn-row';
  btnRow.append(runBtn, againBtn, resetBtn);
  exhibit.appendChild(btnRow);

  const explanation = document.createElement('div');
  explanation.className = 'explanation';
  explanation.innerHTML = `
    <strong>What the server sees:</strong> only <span class="tag tag-wire">Blind</span>
    — a random-looking curve point, different every run.<br />
    <strong>What the server never sees:</strong> the password, <code>H(pwd)</code>,
    the blinding factor <code>r</code>, or the <span class="tag tag-rwd">oprf_output</span>.<br />
    <strong>Why unblinding is deterministic:</strong> blinding multiplies the hashed
    password point by <code>r</code>; the server multiplies by its key <code>k</code>;
    unblinding multiplies by <code>r⁻¹</code>. The <code>r</code> cancels, leaving
    <code>k·H(pwd)</code> regardless of which <code>r</code> you picked.
  `;
  exhibit.appendChild(explanation);

  exhibit.appendChild(
    createDetails(
      'For the cryptographer: why this is more than "it looks random"',
      `<p>The wire value is <code>blinded = r·H(pwd)</code> where <code>H</code> is
       hash-to-curve (SSWU) on P-256 and <code>r</code> is a uniform non-zero scalar.
       Since scalar multiplication by a uniform <code>r</code> maps any fixed point to
       a uniformly random group element, <code>blinded</code> is distributed
       independently of the password — this is <em>information-theoretic</em> blinding of
       the request, not a computational assumption. Obliviousness of the <em>output</em>
       (that the client learns nothing but <code>F(k, pwd)</code> and the server learns
       nothing at all) rests on the one-more-DH / 2HashDH assumption. The final
       <code>oprf_output = Hash(I2OSP(len(pwd),2) || pwd || I2OSP(len(N),2) || N || "Finalize")</code> with
       <code>N = r⁻¹·evaluated</code> re-binds the password into the hash so a malicious
       server swapping <code>evaluated</code> can't make two distinct passwords collide.</p>`,
      'primer'
    )
  );

  return exhibit;
}

// ============================================================
// 3DH visualizer — the authenticated key exchange, drawn
// ============================================================

const SVG_NS = 'http://www.w3.org/2000/svg';
function svgEl(name: string, attrs: Record<string, string>): SVGElement {
  const el = document.createElementNS(SVG_NS, name);
  for (const [k, v] of Object.entries(attrs)) el.setAttribute(k, v);
  return el;
}

/**
 * Draw the three Diffie-Hellman combinations that authenticate an OPAQUE login.
 * Four dots = the four public keys (client static/ephemeral, server
 * static/ephemeral). Three lines = the three DH shared secrets, each labeled
 * with the real first bytes it produced and with what security property it buys.
 * All values come from the actual login (ThreeDHTrace) — nothing is invented.
 */
function createThreeDHDiagram(t: ThreeDHTrace): HTMLElement {
  const wrap = document.createElement('div');
  wrap.className = 'threedh';

  const heading = document.createElement('strong');
  heading.className = 'threedh-title';
  heading.innerHTML =
    'The 3DH that just authenticated this login';
  wrap.appendChild(heading);

  const lede = document.createElement('p');
  lede.className = 'threedh-lede';
  lede.innerHTML =
    'Each side holds two keypairs: a <em>static</em> one (its long-term identity) and a ' +
    'fresh <em>ephemeral</em> one (single-use, this login only). OPAQUE combines them three ' +
    'ways with Diffie-Hellman and stirs all three secrets into one key schedule. The three ' +
    'pairings are what make the handshake mutually authenticated <em>and</em> forward-secret.';
  wrap.appendChild(lede);

  // ---- SVG diagram ----------------------------------------------------------
  // Layout: client keys on the left, server keys on the right, session box
  // centered below. Wide viewBox leaves room for the dot labels either side.
  const W = 440;
  const H = 250;
  const svg = svgEl('svg', {
    viewBox: `0 0 ${W} ${H}`,
    class: 'threedh-svg',
    role: 'img',
    'aria-label':
      'Diagram: client ephemeral and static keys on the left, server ephemeral and static ' +
      'keys on the right. Three lines connect them: ephemeral-to-ephemeral gives forward ' +
      'secrecy, client-ephemeral to server-static and client-static to server-ephemeral give ' +
      'mutual authentication. All three feed one session key.'
  }) as SVGSVGElement;

  // Dot coordinates. Dots sit well inside the viewBox so their outward labels
  // ("client static", "server ephemeral", …) have room and don't clip.
  const cEph = { x: 135, y: 45 };
  const cStat = { x: 135, y: 120 };
  const sEph = { x: 305, y: 45 };
  const sStat = { x: 305, y: 120 };
  const session = { x: 220, y: 210 };

  const lines: Array<{
    a: { x: number; y: number };
    b: { x: number; y: number };
    cls: string;
    id: string;
  }> = [
    { a: cEph, b: sEph, cls: 'dh1', id: 'dh1-line' }, // eph × eph
    { a: cEph, b: sStat, cls: 'dh2', id: 'dh2-line' }, // eph × static
    { a: cStat, b: sEph, cls: 'dh3', id: 'dh3-line' } // static × eph
  ];
  for (const ln of lines) {
    svg.appendChild(
      svgEl('line', {
        x1: String(ln.a.x),
        y1: String(ln.a.y),
        x2: String(ln.b.x),
        y2: String(ln.b.y),
        class: `threedh-line threedh-line-${ln.cls}`
      })
    );
  }

  // Lines from each dot down into the session box.
  for (const p of [cEph, cStat, sEph, sStat]) {
    svg.appendChild(
      svgEl('line', {
        x1: String(p.x),
        y1: String(p.y),
        x2: String(session.x),
        y2: String(session.y - 18),
        class: 'threedh-feed'
      })
    );
  }

  const dot = (p: { x: number; y: number }, label: string, side: 'l' | 'r') => {
    svg.appendChild(svgEl('circle', { cx: String(p.x), cy: String(p.y), r: '9', class: `threedh-dot threedh-dot-${side}` }));
    const txt = svgEl('text', {
      x: String(side === 'l' ? p.x - 14 : p.x + 14),
      y: String(p.y + 4),
      class: 'threedh-dotlabel',
      'text-anchor': side === 'l' ? 'end' : 'start'
    });
    txt.textContent = label;
    svg.appendChild(txt);
  };
  dot(cEph, 'client ephemeral', 'l');
  dot(cStat, 'client static', 'l');
  dot(sEph, 'server ephemeral', 'r');
  dot(sStat, 'server static', 'r');

  // Session key box.
  svg.appendChild(
    svgEl('rect', {
      x: String(session.x - 60),
      y: String(session.y - 18),
      width: '120',
      height: '34',
      rx: '6',
      class: 'threedh-session'
    })
  );
  const sessLabel = svgEl('text', {
    x: String(session.x),
    y: String(session.y + 4),
    class: 'threedh-sessionlabel',
    'text-anchor': 'middle'
  });
  sessLabel.textContent = 'session key';
  svg.appendChild(sessLabel);

  wrap.appendChild(svg);

  // ---- Per-line explanation cards (with the real DH bytes) ------------------
  const legend = document.createElement('div');
  legend.className = 'threedh-legend';

  const shortHex = (b: Uint8Array) => hex(b.subarray(0, 6)) + '…';
  const rows: Array<{ cls: string; name: string; pairing: string; buys: string; buysCls: string; bytes: Uint8Array }> = [
    {
      cls: 'dh1',
      name: 'dh1',
      pairing: 'client ephemeral × server ephemeral',
      buys: 'forward secrecy',
      buysCls: 'buys-fs',
      bytes: t.dh1
    },
    {
      cls: 'dh2',
      name: 'dh2',
      pairing: 'client ephemeral × server static',
      buys: 'authenticates the server',
      buysCls: 'buys-auth',
      bytes: t.dh2
    },
    {
      cls: 'dh3',
      name: 'dh3',
      pairing: 'client static × server ephemeral',
      buys: 'authenticates the client',
      buysCls: 'buys-auth',
      bytes: t.dh3
    }
  ];
  rows.forEach(r => {
    const card = document.createElement('div');
    card.className = `threedh-row threedh-row-${r.cls}`;
    card.innerHTML =
      `<span class="threedh-swatch threedh-swatch-${r.cls}" aria-hidden="true"></span>` +
      `<div class="threedh-rowbody">` +
      `<span class="threedh-rowname"><code>${r.name}</code> = ${escapeHtml(r.pairing)}</span>` +
      `<span class="threedh-buys ${r.buysCls}">${escapeHtml(r.buys)}</span>` +
      `<span class="threedh-bytes">shared secret ${escapeHtml(shortHex(r.bytes))} (mixed into the key schedule)</span>` +
      `</div>`;
    legend.appendChild(card);
  });
  wrap.appendChild(legend);

  const why = document.createElement('p');
  why.className = 'threedh-why';
  why.innerHTML =
    '<strong>Why three, not one?</strong> <code>dh1</code> uses only the throwaway ephemeral ' +
    'keys, so even if both long-term keys leak later, this session key can’t be recomputed — ' +
    'that is <span class="buys-fs">forward secrecy</span>. <code>dh2</code> and <code>dh3</code> ' +
    'each fold in one side’s <em>static</em> key, so only the party holding that long-term ' +
    'secret can produce the matching MAC — that is <span class="buys-auth">mutual ' +
    'authentication</span>. The key schedule is <code>HKDF-Extract("", dh1 ‖ dh2 ‖ dh3)</code>: ' +
    'drop any one and both the session key and the MACs change, so the handshake fails.';
  wrap.appendChild(why);

  return wrap;
}

/**
 * A pokeable forward-secrecy demonstration attached under the 3DH diagram.
 *
 * Everything below is *run*, not narrated. Pressing the button:
 *
 *   1. seals a fake application record under the session key the learner just
 *      watched being agreed (session A);
 *   2. runs a second, complete login for the same account (session B) — same
 *      long-term keys, fresh ephemerals — and seals a record under its key;
 *   3. gives a simulated attacker the leaked session key A *and* both
 *      long-term secret keys *and* the recorded transcript, then has them
 *      rebuild as much of session B's key schedule as those inputs allow, and
 *      reports what the AES-GCM tags actually did;
 *   4. re-runs the identical key schedule over a *static-only* ikm —
 *      DH(client_static, server_static), no ephemeral terms — and reports what
 *      the same attacker gets against that scheme instead.
 *
 * Step 3 is the property holding; step 4 is the property failing. Both
 * outcomes are read off real GCM verifications and real byte comparisons, so
 * the negative case is reachable rather than described.
 */
interface FsPokeContext {
  record: RegistrationRecord;
  serverPrivate: Uint8Array;
  serverPublic: Uint8Array;
  password: string;
  username: string;
  threeDH: ThreeDHTrace;
}

/** One measured outcome: what was attempted, and what actually happened. */
interface FsMeasurement {
  what: string;
  detail: string;
  /** true when the attacker succeeded at this step. */
  attackerWon: boolean;
  /** true when this outcome is the *good* one for forward secrecy. */
  good: boolean;
}

function addForwardSecrecyPoke(
  host: HTMLElement,
  sessionKey: Uint8Array,
  ctx: FsPokeContext
): void {
  const wrap = document.createElement('div');
  wrap.className = 'fs-poke';

  const h = document.createElement('strong');
  h.className = 'fs-poke-title';
  h.textContent = 'Poke the forward-secrecy claim';
  wrap.appendChild(h);

  const p = document.createElement('p');
  p.className = 'fs-poke-lede';
  p.innerHTML =
    'Suppose an attacker records this whole login off the wire, later steals ' +
    'this exact <span class="tag tag-rwd">session key</span>, and steals <em>both</em> ' +
    'long-term secret keys on top of that. Rather than tell you what happens, this ' +
    'panel runs a second login, encrypts traffic under each session key, hands the ' +
    'attacker everything listed above, and reports which AES-256-GCM tags verified.';
  wrap.appendChild(p);

  const out = createStatusRegion('fs-poke-out');
  wrap.appendChild(out);

  const enc = new TextEncoder();
  const dec = new TextDecoder();

  const runAttack = async (): Promise<void> => {
    out.replaceChildren();

    const pending = document.createElement('p');
    pending.className = 'fs-pending';
    pending.textContent = 'Running a second login and replaying the attack…';
    out.appendChild(pending);

    // ---- Session A: the login the learner just stepped through --------------
    const traceA = ctx.threeDH;
    const nonceA = crypto.getRandomValues(new Uint8Array(12));
    const plainA = enc.encode('session A traffic: GET /account');
    const sealedA = await aeadSeal(sessionKey, nonceA, plainA);

    // ---- Session B: a genuinely fresh second login, same account ------------
    const b1 = await clientLoginStep1(ctx.password, ctx.username);
    const b2 = await serverLoginStep2(b1.ke1, ctx.record, ctx.serverPrivate, ctx.serverPublic);
    const b3 = await clientLoginStep3(b2.ke2, b1.clientState);
    const sessionKeyB = b3.sessionKey;
    const traceB = b3.threeDH;
    const nonceB = crypto.getRandomValues(new Uint8Array(12));
    const plainB = enc.encode('session B traffic: GET /account');
    const sealedB = await aeadSeal(sessionKeyB, nonceB, plainB);

    // ---- What the attacker holds -------------------------------------------
    const stolenServerStatic = ctx.serverPrivate;
    const stolenClientStatic = traceA.clientStaticPrivate;

    const results: FsMeasurement[] = [];

    // (1) The leaked key against the session it belongs to.
    const openedA = await aeadOpen(sessionKey, nonceA, sealedA);
    results.push({
      what: 'Leaked session key A vs. session A traffic',
      detail:
        openedA === null
          ? 'GCM tag rejected — nothing recovered'
          : `GCM tag verified — recovered “${dec.decode(openedA)}”`,
      attackerWon: openedA !== null,
      good: false
    });

    // (2) The same leaked key against the *next* session's traffic.
    const crossOpen = await aeadOpen(sessionKey, nonceB, sealedB);
    results.push({
      what: 'Leaked session key A vs. session B traffic',
      detail:
        crossOpen === null
          ? 'GCM tag rejected — nothing recovered'
          : `GCM tag verified — recovered “${dec.decode(crossOpen)}”`,
      attackerWon: crossOpen !== null,
      good: crossOpen === null
    });

    // (3) Rebuild session B's key schedule from the stolen long-term keys plus
    //     the recorded transcript. dh2 and dh3 fall out; dh1 does not, because
    //     both of its inputs were ephemeral private keys that no longer exist.
    const rebuiltDh2 = dh(stolenServerStatic, traceB.clientEphemeralPublic);
    const rebuiltDh3 = dh(stolenClientStatic, traceB.serverEphemeralPublic);
    const dh2Exact = hex(rebuiltDh2) === hex(traceB.dh2);
    const dh3Exact = hex(rebuiltDh3) === hex(traceB.dh3);
    results.push({
      what: 'Rebuild dh2 and dh3 for session B from the stolen long-term keys',
      detail:
        `dh2 ${dh2Exact ? 'matches' : 'does NOT match'} the real dh2; ` +
        `dh3 ${dh3Exact ? 'matches' : 'does NOT match'} the real dh3 — ` +
        'two of the three terms recovered exactly',
      attackerWon: dh2Exact && dh3Exact,
      good: false
    });

    // dh1 = ephemeral × ephemeral. The attacker can only guess it.
    const guessedDh1 = crypto.getRandomValues(new Uint8Array(traceB.dh1.byteLength));
    const rebuiltKeyB = keySchedule(
      concat(guessedDh1, rebuiltDh2, rebuiltDh3),
      traceB.preambleHash
    ).sessionKey;
    const rebuiltMatches = hex(rebuiltKeyB) === hex(sessionKeyB);
    const rebuiltOpen = await aeadOpen(rebuiltKeyB, nonceB, sealedB);
    results.push({
      what: 'Derive session key B from that rebuild (one guess at dh1)',
      detail:
        `derived ${bytesToHex(rebuiltKeyB, 8)} vs. real ${bytesToHex(sessionKeyB, 8)} — ` +
        `${rebuiltMatches ? 'identical' : 'different'}; traffic ` +
        `${rebuiltOpen === null ? 'did NOT decrypt' : 'DECRYPTED'}`,
      attackerWon: rebuiltOpen !== null,
      good: rebuiltOpen === null && !rebuiltMatches
    });

    // (4) The same attacker, the same stolen keys, against a static-only
    //     scheme: identical key schedule, but the ikm is the long-term-only
    //     Diffie-Hellman with no ephemeral term at all.
    const staticIkmServerSide = dh(stolenServerStatic, ctx.record.clientPublicKey);
    const staticIkmClientSide = dh(stolenClientStatic, traceA.serverStaticPublic);
    const staticAgrees = hex(staticIkmServerSide) === hex(staticIkmClientSide);
    const staticKeyA = keySchedule(staticIkmServerSide, traceA.preambleHash).sessionKey;
    const staticKeyB = keySchedule(staticIkmServerSide, traceB.preambleHash).sessionKey;
    const staticSealedA = await aeadSeal(staticKeyA, nonceA, plainA);
    const staticSealedB = await aeadSeal(staticKeyB, nonceB, plainB);
    // The attacker recomputes both from the *stolen client* side, independently.
    const attackerStaticA = keySchedule(staticIkmClientSide, traceA.preambleHash).sessionKey;
    const attackerStaticB = keySchedule(staticIkmClientSide, traceB.preambleHash).sessionKey;
    const staticOpenA = await aeadOpen(attackerStaticA, nonceA, staticSealedA);
    const staticOpenB = await aeadOpen(attackerStaticB, nonceB, staticSealedB);
    results.push({
      what: 'Same attack against a static-only scheme (ikm = DH(client_static, server_static))',
      detail:
        `long-term shared secret ${staticAgrees ? 'recomputed exactly' : 'not recomputed'}; ` +
        `session A traffic ${staticOpenA === null ? 'did NOT decrypt' : 'DECRYPTED'}; ` +
        `session B traffic ${staticOpenB === null ? 'did NOT decrypt' : 'DECRYPTED'}`,
      attackerWon: staticOpenA !== null && staticOpenB !== null,
      good: false
    });

    // ---- Render -------------------------------------------------------------
    out.replaceChildren();

    out.appendChild(
      createByteGrid('LEAKED session_key (session A)', sessionKey, {
        variant: 'secret',
        note: 'the attacker now holds every one of these bytes'
      })
    );

    const facts = document.createElement('div');
    facts.className = 'fs-facts';
    results.forEach(r => {
      const row = document.createElement('div');
      row.className = `fs-fact ${r.good ? 'fs-good' : 'fs-bad'}`;
      row.dataset.fsMeasured = r.attackerWon ? 'attacker-won' : 'attacker-blocked';
      row.innerHTML =
        `<span aria-hidden="true">${r.good ? '✓' : '✗'}</span>` +
        `<span><strong>${escapeHtml(r.what)}</strong><br />${escapeHtml(r.detail)}</span>`;
      facts.appendChild(row);
    });
    out.appendChild(facts);

    // The verdict is read off the measurements above, not written in advance.
    const forwardSecrecyHeld = crossOpen === null && rebuiltOpen === null && !rebuiltMatches;
    const staticSchemeBroken = staticOpenA !== null && staticOpenB !== null;

    const verdict = document.createElement('p');
    verdict.className = 'fs-verdict';
    verdict.dataset.fsVerdict = forwardSecrecyHeld ? 'held' : 'broken';
    verdict.innerHTML =
      `<strong>Measured verdict:</strong> against 3DH, forward secrecy ` +
      `<strong>${forwardSecrecyHeld ? 'HELD' : 'FAILED'}</strong> — the attacker held the leaked ` +
      `session key and both long-term secret keys and still could not open session B. Against ` +
      `the static-only scheme, the same attacker ` +
      `<strong>${staticSchemeBroken ? 'opened both sessions' : 'opened neither session'}</strong>. ` +
      `The one input the attacker could not reconstruct is <code>dh1</code> = ephemeral × ` +
      `ephemeral: both private halves were discarded when the handshake finished.`;
    out.appendChild(verdict);

    const caveat = document.createElement('p');
    caveat.className = 'fs-caveat';
    caveat.innerHTML =
      'One claim this panel deliberately does <em>not</em> measure: that the leaked session key ' +
      'reveals nothing about the password. That is an argument about HKDF being one-way, not ' +
      'something a browser can demonstrate by running it — so it is stated as an argument here, ' +
      'not scored as a result.';
    out.appendChild(caveat);
  };

  const btn = createButton('Leak the session key and run the attack', () => runAttack());
  wrap.appendChild(btn);
  host.appendChild(wrap);
}

// ============================================================
// Exhibit 3: Registration + stepped KE1 → KE2 → KE3 login
// ============================================================

function createExhibit3(): HTMLElement {
  const exhibit = createContainer('Exhibit 3: Registration and the Login Handshake');
  exhibit.id = 'exhibit-reg';

  // ---- Tabs (ARIA Authoring Practices tab pattern) --------------------------
  const tabContainer = document.createElement('div');
  tabContainer.className = 'tabs';
  tabContainer.setAttribute('role', 'tablist');
  tabContainer.setAttribute('aria-label', 'Protocol step');

  const regTabId = 'ex3-tab-reg';
  const logTabId = 'ex3-tab-log';
  const regPanelId = 'ex3-panel-reg';
  const logPanelId = 'ex3-panel-log';

  const mkTab = (id: string, text: string, controls: string, selected: boolean) => {
    const t = document.createElement('button');
    t.type = 'button';
    t.id = id;
    t.textContent = text;
    t.className = selected ? 'tab active' : 'tab';
    t.setAttribute('role', 'tab');
    t.setAttribute('aria-selected', String(selected));
    t.setAttribute('aria-controls', controls);
    t.tabIndex = selected ? 0 : -1;
    return t;
  };
  const regTab = mkTab(regTabId, 'REGISTRATION', regPanelId, true);
  const logTab = mkTab(logTabId, 'LOGIN', logPanelId, false);
  tabContainer.append(regTab, logTab);
  exhibit.appendChild(tabContainer);

  // ---- Registration panel ---------------------------------------------------
  const regPanel = document.createElement('div');
  regPanel.id = regPanelId;
  regPanel.className = 'protocol-panel active';
  regPanel.setAttribute('role', 'tabpanel');
  regPanel.setAttribute('aria-labelledby', regTabId);
  regPanel.tabIndex = 0;

  const regIntro = document.createElement('p');
  regIntro.innerHTML =
    'After the server evaluates the blinded request, the client uploads its public key, masking key, and envelope. ' +
    'The password stays on the client. See <a href="https://www.rfc-editor.org/rfc/rfc9807.html#section-5.1">RFC 9807 §5.1</a>.';
  regPanel.appendChild(regIntro);

  const { wrap: regUserWrap, input: regUsername } = createLabeledInput('Username', 'alice');
  const { wrap: regPwWrap, input: regPassword } = createLabeledInput('Password', 'library2026');
  regPanel.append(regUserWrap, regPwWrap);

  const regResultHost = document.createElement('div');

  const regRegisterBtn = createButton('Register', async () => {
    const serverPrivRaw = p256.utils.randomSecretKey();
    const serverPubRaw = p256.getPublicKey(serverPrivRaw, true);
    const serverOprfKey = generateOprfKey();

    const { record } = await register(
      regPassword.value,
      regUsername.value,
      serverOprfKey.oprfPrivate,
      serverPubRaw
    );

    setDemoSession({
      record,
      serverPrivate: serverPrivRaw,
      serverPublic: serverPubRaw,
      password: regPassword.value,
      username: regUsername.value
    });

    const result = createStatusRegion('reg-result');
    const done = document.createElement('div');
    const uploadBytes = record.clientPublicKey.length + record.maskingKey.length + record.envelope.length;
    done.innerHTML = `<strong class="status-success"><span aria-hidden="true">✓</span>
      Registered — the client uploaded ${uploadBytes} bytes to the server for "${escapeHtml(record.credentialIdentifier)}".</strong>`;
    result.appendChild(done);
    result.appendChild(
      createByteGrid('client_public_key (client → server)', record.clientPublicKey, { variant: 'wire' })
    );
    result.appendChild(
      createByteGrid('masking_key (client → server)', record.maskingKey, {
        variant: 'wire',
        labelHtml: termHtml('masking_key') + ' <span class="grid-hint">(client → server)</span>'
      })
    );
    result.appendChild(
      createByteGrid('envelope (client → server)', record.envelope, {
        variant: 'wire',
        labelHtml: termHtml('envelope') + ' <span class="grid-hint">(client → server)</span>',
        note: 'nonce || HMAC(auth_key, nonce || cleartext_creds) — no password inside'
      })
    );
    const zero = document.createElement('strong');
    zero.className = 'status-success';
    zero.innerHTML = '<span aria-hidden="true">✓</span> Zero password bytes stored on the server.';
    result.appendChild(zero);
    regResultHost.replaceChildren(result);
  });
  regPanel.append(regRegisterBtn, regResultHost);

  // ---- Login panel: stepped handshake --------------------------------------
  const logPanel = document.createElement('div');
  logPanel.id = logPanelId;
  logPanel.className = 'protocol-panel';
  logPanel.setAttribute('role', 'tabpanel');
  logPanel.setAttribute('aria-labelledby', logTabId);
  logPanel.hidden = true;
  logPanel.tabIndex = 0;

  const logIntro = document.createElement('p');
  logIntro.innerHTML =
    'Login is a <strong>three-message handshake</strong>: KE1 (client→server), KE2 (server→client), ' +
    'KE3 (client→server). Step through them one at a time and watch what each message carries — ' +
    'and, just as important, what it does <em>not</em>.';
  logPanel.appendChild(logIntro);

  const { wrap: logUserWrap, input: logUsername } = createLabeledInput('Username', 'alice');
  const { wrap: logPwWrap, input: logPassword } = createLabeledInput('Password', 'library2026');

  const wrongWrap = document.createElement('div');
  wrongWrap.className = 'field field-check';
  const wrongCb = document.createElement('input');
  wrongCb.type = 'checkbox';
  wrongCb.id = `input-${++inputIdCounter}`;
  const wrongLabel = document.createElement('label');
  wrongLabel.setAttribute('for', wrongCb.id);
  wrongLabel.textContent = 'Log in with the WRONG password (watch the MAC fail)';
  wrongWrap.append(wrongCb, wrongLabel);

  logPanel.append(logUserWrap, logPwWrap, wrongWrap);

  // The animated CLIENT | SERVER stage where message cards move across.
  const { container: stage, left: clientCol, right: serverCol } = createTwoColumn();
  stage.classList.add('handshake-stage');
  const clientLog = document.createElement('div');
  clientLog.className = 'wire-log';
  clientCol.appendChild(clientLog);
  const serverLog = document.createElement('div');
  serverLog.className = 'wire-log';
  serverCol.appendChild(serverLog);
  logPanel.appendChild(stage);

  const stepStatus = createStatusRegion('handshake-status');
  logPanel.appendChild(stepStatus);

  // Handshake driver state.
  type Phase = 'idle' | 'ke1' | 'ke2' | 'ke3' | 'done' | 'failed';
  let phase: Phase = 'idle';
  let ke1: AKEMessage1 | null = null;
  let clientState: ClientState | null = null;
  let ke2: AKEMessage2 | null = null;
  let serverState: ServerState | null = null;
  let ke3: AKEMessage3 | null = null;
  let threeDH: ThreeDHTrace | null = null;
  // Credentials the current attempt was driven with — the forward-secrecy
  // exhibit replays a second real login with them.
  let usedPassword = '';
  let usedUsername = '';

  const stepBtn = createButton('Start login →', () => advance());
  const restartBtn = createButton('Restart', () => resetHandshake());
  restartBtn.classList.add('btn-secondary');
  const btnRow = document.createElement('div');
  btnRow.className = 'btn-row';
  btnRow.append(stepBtn, restartBtn);
  logPanel.appendChild(btnRow);

  const addMsgCard = (
    col: HTMLElement,
    dir: 'to-server' | 'to-client',
    title: string,
    contains: Array<{ label: string; bytes?: Uint8Array; text?: string; labelHtml?: string }>,
    notContains: string[]
  ) => {
    const card = document.createElement('div');
    card.className = `msg-card ${dir}`;
    const h = document.createElement('div');
    h.className = 'msg-card-head';
    h.innerHTML = `<span class="msg-arrow" aria-hidden="true">${
      dir === 'to-server' ? '→' : '←'
    }</span> ${title} <span class="msg-dir">${
      dir === 'to-server' ? 'to server' : 'to client'
    }</span>`;
    card.appendChild(h);

    contains.forEach(item => {
      if (item.bytes) {
        card.appendChild(
          createByteGrid(item.label, item.bytes, {
            variant: 'wire',
            maxBytes: 16,
            labelHtml: item.labelHtml
          })
        );
      } else {
        const line = document.createElement('div');
        line.className = 'msg-line';
        line.innerHTML = `<strong>${escapeHtml(item.label)}:</strong> ${escapeHtml(item.text ?? '')}`;
        card.appendChild(line);
      }
    });

    const payloadBytes = contains.reduce((total, item) => total + (item.bytes?.byteLength ?? 0), 0);
    if (payloadBytes > 0) {
      const total = document.createElement('div');
      total.className = 'msg-line msg-byte-total';
      total.dataset.messageBytes = String(payloadBytes);
      total.innerHTML = `<strong>Serialized payload:</strong> ${payloadBytes} bytes total across the fields above.`;
      card.appendChild(total);
    }

    const nc = document.createElement('div');
    nc.className = 'msg-notcontains';
    nc.innerHTML =
      '<strong>Not on the wire:</strong> ' +
      notContains.map(x => `<span class="never-chip">${escapeHtml(x)}</span>`).join(' ');
    card.appendChild(nc);
    col.appendChild(card);
  };

  const resetHandshake = () => {
    phase = 'idle';
    ke1 = clientState = ke2 = serverState = ke3 = null;
    threeDH = null;
    clientLog.replaceChildren();
    serverLog.replaceChildren();
    logPanel.querySelectorAll('.threedh-reveal').forEach(el => el.remove());
    stepStatus.textContent = '';
    stepBtn.textContent = 'Start login →';
    stepBtn.disabled = false;
    stage.classList.remove('stage-failed');
  };

  const fail = (step: string, message: string) => {
    phase = 'failed';
    stage.classList.add('stage-failed');
    const box = createStatusRegion('login-result error', true);
    box.innerHTML = `<strong class="status-error"><span aria-hidden="true">✗</span>
      HANDSHAKE ABORTED at ${escapeHtml(step)}</strong><br />${escapeHtml(message)}`;
    serverLog.appendChild(box);
    stepStatus.textContent = `${step}: ${message}`;
    stepBtn.textContent = 'Start login →';
  };

  const advance = async () => {
    const s = demoSession;
    if (!s) {
      stepStatus.textContent = 'Register first (Registration tab), then step through login.';
      return;
    }

    if (phase === 'done' || phase === 'failed') resetHandshake();

    if (phase === 'idle') {
      // ---- KE1: client → server -------------------------------------------
      const usePwd = wrongCb.checked ? logPassword.value + '_WRONG' : logPassword.value;
      usedPassword = usePwd;
      usedUsername = logUsername.value;
      const r = await clientLoginStep1(usePwd, logUsername.value);
      ke1 = r.ke1;
      clientState = r.clientState;
      addMsgCard(
        clientLog,
        'to-server',
        'KE1',
        [
          {
            label: 'blinded_message',
            labelHtml: termHtml('blinded_message') + ' <span class="grid-hint">(r·H(pwd))</span>',
            bytes: ke1.blindedMessage
          },
          { label: 'client_nonce', bytes: ke1.clientNonce },
          {
            label: 'client_keyshare',
            labelHtml: termHtml('client_keyshare', 'keyshare') + ' <span class="grid-hint">(ephemeral pk)</span>',
            bytes: ke1.clientKeyshare
          }
        ],
        ['the password', 'the unblinded OPRF output', 'the client static secret key']
      );
      phase = 'ke1';
      stepStatus.textContent = wrongCb.checked
        ? 'KE1 sent with the WRONG password. The blinded point still looks valid — the server cannot tell yet. The break will surface at KE3.'
        : 'KE1 sent: a blinded password point + a fresh ephemeral key. The password itself never leaves the client.';
      stepBtn.textContent = 'Send KE2 (server) →';
      return;
    }

    if (phase === 'ke1' && ke1) {
      // ---- KE2: server → client -------------------------------------------
      const r = await serverLoginStep2(ke1, s.record, s.serverPrivate, s.serverPublic);
      ke2 = r.ke2;
      serverState = r.serverState;
      addMsgCard(
        serverLog,
        'to-client',
        'KE2',
        [
          {
            label: 'evaluated_message',
            labelHtml: termHtml('evaluated_message') + ' <span class="grid-hint">(k·blinded)</span>',
            bytes: ke2.credentialResponse.evaluatedMessage
          },
          {
            label: 'masking_nonce',
            labelHtml: termHtml('masking_nonce') + ' <span class="grid-hint">(credential-response pad nonce)</span>',
            bytes: ke2.credentialResponse.maskingNonce
          },
          {
            label: 'masked_response',
            labelHtml: termHtml('masked_response') + ' <span class="grid-hint">(pk‖envelope ⊕ pad)</span>',
            bytes: ke2.credentialResponse.maskedResponse
          },
          { label: 'server_nonce', bytes: ke2.serverNonce },
          {
            label: 'server_keyshare',
            labelHtml: termHtml('server_keyshare', 'keyshare') + ' <span class="grid-hint">(ephemeral pk)</span>',
            bytes: ke2.serverKeyshare
          },
          {
            label: 'server_mac',
            labelHtml: termHtml('server_mac') + ' <span class="grid-hint">(over the ' + termHtml('preamble') + ')</span>',
            bytes: ke2.serverMac
          }
        ],
        ['the OPRF key k', 'the server static secret key', 'anything about the password']
      );
      phase = 'ke2';
      stepStatus.textContent =
        'KE2 sent: 259 payload bytes — the OPRF evaluation, masking nonce, masked credentials, server nonce, server keyshare, and server handshake MAC.';
      stepBtn.textContent = 'Send KE3 (client) →';
      return;
    }

    if (phase === 'ke2' && ke2 && clientState) {
      // ---- KE3: client unblinds, recovers envelope, verifies server MAC ----
      try {
        const r = await clientLoginStep3(ke2, clientState);
        ke3 = r.ke3;
        addMsgCard(
          clientLog,
          'to-server',
          'KE3',
          [{
            label: 'client_mac',
            labelHtml: termHtml('client_mac') + ' <span class="grid-hint">(over H(preamble ‖ server_mac))</span>',
            bytes: ke3.clientMac
          }],
          ['the password', 'the raw OPRF output', 'the recovered client secret key']
        );
        phase = 'ke3';
        stepStatus.textContent =
          'Client recovered the OPRF output and static key. Envelope authentication passed; the server handshake MAC was verified as a separate check. The client then sent its own MAC for the server to verify.';
        stepBtn.textContent = 'Server verifies KE3 →';

        // Stash session-key material + the real 3DH trace for the final step.
        threeDH = r.threeDH;
        (advance as unknown as { _sk?: Uint8Array; _ek?: Uint8Array })._sk = r.sessionKey;
        (advance as unknown as { _sk?: Uint8Array; _ek?: Uint8Array })._ek = r.exportKey;
      } catch (e) {
        // Wrong password path: unmasking, envelope recovery, or server-MAC
        // verification fails inside clientLoginStep3.
        fail(
          'KE3 (client envelope recovery)',
          `${(e as Error).message}. A wrong password derives the wrong OPRF and ` +
            `randomized_password values, so credential-response validation or envelope ` +
            `authentication fails. The client aborts before proving anything to the server.`
        );
      }
      return;
    }

    if (phase === 'ke3' && ke3 && serverState) {
      // ---- Server verifies client MAC -------------------------------------
      try {
        const finalKey = await serverFinalize(ke3, serverState);
        const sk = (advance as unknown as { _sk?: Uint8Array })._sk;
        const ek = (advance as unknown as { _ek?: Uint8Array })._ek;
        if (!sk || hex(sk) !== hex(finalKey)) throw new Error('Session key mismatch');

        const box = createStatusRegion('login-result success');
        const head = document.createElement('strong');
        head.className = 'status-success';
        head.innerHTML = '<span aria-hidden="true">✓</span> LOGIN SUCCESSFUL — both sides agree on the session key';
        box.appendChild(head);
        box.appendChild(createByteGrid('session_key (client == server)', finalKey, { variant: 'secret' }));
        if (ek) box.appendChild(createByteGrid('export_key (client only)', ek, { variant: 'secret' }));
        serverLog.appendChild(box);

        // Now unveil the 3DH that produced this session key + mutual auth.
        if (threeDH) {
          const dhBox = document.createElement('div');
          dhBox.className = 'threedh-reveal';
          dhBox.appendChild(createThreeDHDiagram(threeDH));
          logPanel.appendChild(dhBox);
          addForwardSecrecyPoke(dhBox, finalKey, {
            record: s.record,
            serverPrivate: s.serverPrivate,
            serverPublic: s.serverPublic,
            // The credentials the handshake we just watched actually used —
            // reaching 'done' means they were the correct ones.
            password: usedPassword,
            username: usedUsername,
            threeDH
          });
        }

        phase = 'done';
        stepStatus.textContent =
          'Server verified the client MAC. Mutual authentication complete; the ephemeral 3DH gives forward secrecy. See the 3DH diagram below for how. Press Restart to try the wrong-password path.';
        stepBtn.textContent = 'Done ✓';
        stepBtn.disabled = true;
      } catch (e) {
        fail('server verification of KE3', (e as Error).message);
      }
      return;
    }
  };

  // ---- Tab switching -------------------------------------------------------
  const selectTab = (which: 'reg' | 'log', focusTab = true) => {
    const activeTab = which === 'reg' ? regTab : logTab;
    const inactiveTab = which === 'reg' ? logTab : regTab;
    const activePanel = which === 'reg' ? regPanel : logPanel;
    const inactivePanel = which === 'reg' ? logPanel : regPanel;

    activeTab.classList.add('active');
    activeTab.setAttribute('aria-selected', 'true');
    activeTab.tabIndex = 0;
    inactiveTab.classList.remove('active');
    inactiveTab.setAttribute('aria-selected', 'false');
    inactiveTab.tabIndex = -1;

    activePanel.classList.add('active');
    activePanel.hidden = false;
    inactivePanel.classList.remove('active');
    inactivePanel.hidden = true;
    if (focusTab) activeTab.focus();
  };
  regTab.onclick = () => selectTab('reg');
  logTab.onclick = () => selectTab('log');

  // The protocol map (Exhibit 0) links to #exhibit-login. Honor that by opening
  // the LOGIN tab and scrolling the exhibit into view, without stealing focus.
  const honorLoginHash = () => {
    if (location.hash === '#exhibit-login') {
      selectTab('log', false);
      exhibit.scrollIntoView({ behavior: 'smooth', block: 'start' });
    }
  };
  window.addEventListener('hashchange', honorLoginHash);

  const onTabKey = (e: KeyboardEvent) => {
    switch (e.key) {
      case 'ArrowRight':
      case 'ArrowDown':
        e.preventDefault();
        selectTab(document.activeElement === regTab ? 'log' : 'reg');
        break;
      case 'ArrowLeft':
      case 'ArrowUp':
        e.preventDefault();
        selectTab(document.activeElement === logTab ? 'reg' : 'log');
        break;
      case 'Home':
        e.preventDefault();
        selectTab('reg');
        break;
      case 'End':
        e.preventDefault();
        selectTab('log');
        break;
    }
  };
  regTab.addEventListener('keydown', onTabKey);
  logTab.addEventListener('keydown', onTabKey);

  exhibit.append(regPanel, logPanel);
  return exhibit;
}

// ============================================================
// Exhibit 4: Server Database Breach — the attacks actually run
// ============================================================

/**
 * Everything a breach hands the attacker, and nothing else: the server's
 * per-user record (client_public_key, masking_key, envelope, oprf_key) plus
 * the server's own public key. Deliberately does NOT carry the password or
 * the server's private key — if an attack in here needed either, it would
 * fail to compile, which is the point.
 */
interface StolenRecord {
  record: RegistrationRecord;
  serverPublic: Uint8Array;
  username: string;
}

/**
 * One offline password guess, run for real: OPRF-evaluate the candidate with
 * the stolen per-user OPRF key, derive randomized_password (including the
 * scrypt stretch), then try to authenticate the envelope and recover the
 * credentials. `recover()` throws on MAC
 * mismatch, so a returned `true` means the envelope genuinely authenticated
 * and the client credentials were recovered.
 */
function tryOfflineGuess(stolen: StolenRecord, candidate: string): boolean {
  const bytes = new TextEncoder().encode(candidate);
  const { blind, blinded } = oprfBlind(bytes);
  const evaluated = oprfBlindEvaluate(stolen.record.oprfKey, blinded);
  const oprfOutput = oprfFinalize(bytes, blind, evaluated);
  const randomizedPwd = deriveRandomizedPassword(oprfOutput, stretchScrypt);
  try {
    recover(
      randomizedPwd,
      stolen.serverPublic,
      stolen.record.envelope,
      new Uint8Array(0),
      new TextEncoder().encode(stolen.username)
    );
    return true;
  } catch {
    return false;
  }
}

/** Attack 1: authenticate/recover without the password. Uses a random derived-password value. */
function attackWithoutPassword(stolen: StolenRecord): { opened: boolean; error: string } {
  const guessedRandomizedPassword = crypto.getRandomValues(new Uint8Array(32));
  try {
    recover(
      guessedRandomizedPassword,
      stolen.serverPublic,
      stolen.record.envelope,
      new Uint8Array(0),
      new TextEncoder().encode(stolen.username)
    );
    return { opened: true, error: '' };
  } catch (e) {
    return { opened: false, error: e instanceof Error ? e.message : String(e) };
  }
}

/**
 * Attack 3: is a table built against one user's OPRF key reusable against
 * another's? Evaluate the *same* password under the stolen key and under a
 * different user's key and compare the OPRF outputs.
 */
function attackPrecomputation(
  stolen: StolenRecord,
  password: string
): { sameKeyOut: Uint8Array; otherKeyOut: Uint8Array; reusable: boolean } {
  const bytes = new TextEncoder().encode(password);
  const evalUnder = (key: Uint8Array): Uint8Array => {
    const { blind, blinded } = oprfBlind(bytes);
    return oprfFinalize(bytes, blind, oprfBlindEvaluate(key, blinded));
  };
  const sameKeyOut = evalUnder(stolen.record.oprfKey);
  const otherKeyOut = evalUnder(generateOprfKey().oprfPrivate);
  const reusable =
    sameKeyOut.byteLength === otherKeyOut.byteLength &&
    sameKeyOut.every((b, i) => b === otherKeyOut[i]);
  return { sameKeyOut, otherKeyOut, reusable };
}

/**
 * Attack 4: impersonate the server on the next login using only the breached
 * record. The attacker has no server static private key, so it substitutes its
 * own keypair and runs a genuine KE2. The victim's real client code then runs
 * `clientLoginStep3`; whether that throws is the verdict.
 */
async function attackServerImpersonation(
  stolen: StolenRecord,
  password: string
): Promise<{ accepted: boolean; error: string }> {
  const forged = p256.utils.randomSecretKey();
  const forgedPub = p256.getPublicKey(forged, true);
  const { ke1, clientState } = await clientLoginStep1(password, stolen.username);
  const { ke2 } = await serverLoginStep2(ke1, stolen.record, forged, forgedPub);
  try {
    await clientLoginStep3(ke2, clientState);
    return { accepted: true, error: '' };
  } catch (e) {
    return { accepted: false, error: e instanceof Error ? e.message : String(e) };
  }
}

function createExhibit4(): HTMLElement {
  const exhibit = createContainer('Exhibit 4: Server Database Breach');
  exhibit.id = 'exhibit-breach';

  const intro = document.createElement('p');
  intro.innerHTML =
    'Suppose the attacker steals the entire server record for a user and also the ' +
    "server's OPRF key. What can they actually do? Every verdict below is the " +
    'result of <strong>running the attack</strong> against the envelope you registered in ' +
    'Exhibit 3 — the offline guesses call the same <code>recover()</code> the real client ' +
    'calls, and the timings come from this browser. Nothing here is a canned answer: if ' +
    'an attack succeeded, this panel would say so.';
  exhibit.appendChild(intro);

  const host = document.createElement('div');
  exhibit.appendChild(host);

  const render = async (btn: HTMLButtonElement) => {
    const s = demoSession;
    const analysis = createStatusRegion('breach-analysis');

    if (!s) {
      analysis.innerHTML = `
        <p class="ground-note">No envelope to attack yet. Register in
        <strong>Exhibit 3</strong> first — these attacks run against a real record, so
        there is nothing honest to show until one exists.</p>`;
      host.replaceChildren(analysis);
      return;
    }

    const stolen: StolenRecord = {
      record: s.record,
      serverPublic: s.serverPublic,
      username: s.username
    };

    btn.textContent = 'Running the attacks…';
    analysis.innerHTML = '<p class="ground-note">Running…</p>';
    host.replaceChildren(analysis);
    // Yield so the "running" state paints before the scrypt work blocks the thread.
    await new Promise(r => setTimeout(r, 0));

    // --- Attack 1: authenticate/recover with no password at all ---
    const a1 = attackWithoutPassword(stolen);

    // --- Attack 2: a real offline dictionary attack. The true password is put
    // LAST so the wrong guesses are genuinely tried and genuinely rejected. ---
    const wrongGuesses = ['password', '123456', 'letmein', 'library'].filter(
      g => g !== s.password
    );
    const dictionary = [...wrongGuesses, s.password];
    const t0 = performance.now();
    const results = dictionary.map(c => ({ candidate: c, hit: tryOfflineGuess(stolen, c) }));
    const elapsedMs = performance.now() - t0;
    const perOpMs = elapsedMs / dictionary.length;
    const perSec = 1000 / perOpMs;
    const hits = results.filter(r => r.hit);
    const cracked = hits.length === 1 && hits[0].candidate === s.password;

    // --- Attack 3: is the per-user OPRF key actually per-user? ---
    const a3 = attackPrecomputation(stolen, s.password);

    // --- Attack 4: forge a server using only the breached record ---
    const a4 = await attackServerImpersonation(stolen, s.password);

    btn.textContent = 'Re-run the attacks';

    const guessRows = results
      .map(
        r =>
          `<li><code>${escapeHtml(r.candidate)}</code> — ${
            r.hit
              ? '<strong>envelope authenticated; credentials recovered</strong>'
              : 'MAC mismatch, rejected'
          }</li>`
      )
      .join('');

    analysis.innerHTML = `
      <p class="ground-note">Target: your envelope <code>${bytesToHex(
        s.record.envelope,
        10
      )}</code> for user "${escapeHtml(s.username)}".</p>

      <div class="attack-scenario ${a1.opened ? 'attack-warn' : 'attack-blocked'}">
        <strong>Attack 1 — authenticate the envelope with no password</strong>
        <span>Called <code>recover()</code> with 32 random bytes standing in for
        <code>randomized_password</code>. The client static key and envelope authentication
        key are derived from that value, so random input produces the wrong tag.</span>
        <span class="breach-verdict">${
          a1.opened
            ? '<span aria-hidden="true">⚠</span> IT AUTHENTICATED — the envelope is not binding randomized_password'
            : `<span aria-hidden="true">✗</span> Blocked — <code>${escapeHtml(
                a1.error
              )}</code>`
        }</span>
      </div>

      <div class="attack-scenario ${cracked ? 'attack-warn' : 'attack-blocked'}">
        <strong>Attack 2 — offline dictionary attack (with the stolen OPRF key)</strong>
        <span>Each candidate was run all the way through: OPRF-evaluate under the stolen
        per-user key, <code>randomized_pwd' = HKDF-Extract("", z || scrypt(z))</code>, then
        <code>recover()</code> against your envelope.</span>
        <ul style="margin:0.4rem 0 0.4rem 1.2rem;line-height:1.7">${guessRows}</ul>
        <span>${dictionary.length} guesses took <strong>${elapsedMs.toFixed(
          0
        )} ms</strong> — <strong>${perOpMs.toFixed(0)} ms/guess &asymp; ${perSec.toFixed(
          1
        )} guesses/sec</strong> single-threaded here (scrypt N=2¹⁵, r=8). This small,
        browser-local measurement illustrates one component of guessing cost; password
        entropy and attacker hardware also affect a real attack.</span>
        <span class="breach-verdict">${
          cracked
            ? '<span aria-hidden="true">⚠</span> Possible — the right guess authenticated it and recovered the credentials; the wrong ones did not. Higher-entropy passwords require more guesses, but this small run is not a production cracking bound.'
            : '<span aria-hidden="true">✗</span> No candidate authenticated the envelope in this run.'
        }</span>
      </div>

      <div class="attack-scenario ${a3.reusable ? 'attack-warn' : 'attack-blocked'}">
        <strong>Attack 3 — reuse a precomputed table across users</strong>
        <span>Evaluated the <em>same</em> password under the stolen OPRF key and under a
        different user's freshly generated OPRF key:<br />
        <code>${bytesToHex(a3.sameKeyOut, 12)}</code><br />
        <code>${bytesToHex(a3.otherKeyOut, 12)}</code></span>
        <span class="breach-verdict">${
          a3.reusable
            ? '<span aria-hidden="true">⚠</span> Same output — a table WOULD transfer between users'
            : '<span aria-hidden="true">✓</span> Different outputs — a table built for one user is worthless against another, and neither can be built before the breach hands over a key.'
        }</span>
      </div>

      <div class="attack-scenario ${a4.accepted ? 'attack-warn' : 'attack-blocked'}">
        <strong>Attack 4 — impersonate the server on the next login</strong>
        <span>Ran a genuine KE2 from the stolen record using an attacker-generated static
        keypair (the server's real static private key was not breached), then handed it to
        the victim's real <code>clientLoginStep3</code>. Two things can catch it — the
        forged server public key is bound into <code>cleartext_creds</code>, so the envelope
        MAC fails, and the 3DH needs the real static key, so <code>server_mac</code> fails.
        The error below names whichever fired first.</span>
        <span class="breach-verdict">${
          a4.accepted
            ? '<span aria-hidden="true">⚠</span> THE CLIENT ACCEPTED IT — server authentication is broken'
            : `<span aria-hidden="true">✗</span> Client aborted — <code>${escapeHtml(
                a4.error
              )}</code>`
        }</span>
      </div>

      <p class="ground-note">The stretch is real <code>scrypt</code>, not the illustrative
      <code>k·H(pwd')</code> shorthand, and the per-guess cost above was measured by
      actually making the guesses. Production should raise the KSF cost well above the
      N=2¹⁵ used here to keep the demo responsive.</p>
    `;
    host.replaceChildren(analysis);
  };

  const btn = createButton('Analyze breach', () => render(btn));
  exhibit.appendChild(btn);
  onDemoSession(session => {
    btn.disabled = !session;
    btn.title = session ? '' : 'Register in Exhibit 3 first';
  });
  return exhibit;
}

// ============================================================
// Exhibit 5: Published and Adjacent Systems
// ============================================================

function createExhibit5(): HTMLElement {
  const exhibit = createContainer('Exhibit 5: Published & Adjacent Systems');
  exhibit.id = 'exhibit-systems';

  const deployments = document.createElement('div');
  deployments.className = 'deployments';
  deployments.innerHTML = `
    <div class="deployment">
      <strong>WhatsApp (2021+)</strong><br />
      End-to-End Encrypted Backups<br />
      Password-gated key retrieval from an HSM-based Backup Key Vault. WhatsApp's own
      <a href="https://www.whatsapp.com/security/WhatsApp_Security_Encrypted_Backups_Whitepaper.pdf">security
      white paper</a> (September 2021) names the protocol: "At the heart of the key K
      registration and an ability to later securely retrieve K is the OPAQUE protocol."
      A confirmed, documented OPAQUE deployment.
    </div>
    <div class="deployment">
      <strong>Cloudflare</strong><br />
      Published OPAQUE research and a public demo<br />
      Not a shipped production login path
    </div>
    <div class="deployment">
      <strong>Apple Private Cloud Compute</strong><br />
      A neighbour, not an example: PCC authorizes requests with single-use
      RSA Blind Signatures (RFC 9474), not an OPRF
    </div>
    <div class="deployment">
      <strong>1Password</strong><br />
      Uses SRP for password-and-Secret-Key account authentication and documents
      CPace for an SSO enrollment flow; neither is evidence of an OPAQUE deployment
    </div>
  `;
  exhibit.appendChild(deployments);

  const libraryContext = document.createElement('div');
  libraryContext.className = 'library-context';
  libraryContext.innerHTML = `
    <strong>OPAQUE and Library Patron Privacy</strong><br />
    <br />
    Current library systems: Patron enters password → sent to ILS server<br />
    Risk: ILS breach exposes patron passwords (reuse risk for bank, email)<br />
    <br />
    OPAQUE deployment would mean:<br />
    ✓ No plaintext password or conventional password hash in the stolen record<br />
    ⚠ A stolen record plus OPRF key still permits per-user offline guesses<br />
    ✓ Password reuse is not directly exposed unless a guess recovers the password<br />
    ✓ Mutual auth: patron verifies server identity<br />
    ✓ Session keys ephemeral (forward secrecy)<br />
    <br />
    Status: RFC 9807 (IRTF 2025) published. Library ILS vendors not yet implementing.<br />
    Advocacy needed: SirsiDynix, Innovative Interfaces, EBSCO
  `;
  exhibit.appendChild(libraryContext);

  return exhibit;
}

// ============================================================
// Main
// ============================================================

function initApp() {
  const header = document.getElementById('app-header');
  const main = document.getElementById('main-content');
  if (!header || !main) return;

  header.classList.add('cl-hero');

  header.innerHTML = `
    <div class="cl-hero-main">
      <h1 class="cl-hero-title">OPAQUE</h1>
      <p class="cl-hero-sub">aPAKE · RFC 9807</p>
      <p class="cl-hero-desc">Runs the real OPRF → authenticated envelope (${ENVELOPE_FORMAT}) → 3-message 3DH handshake so you can step through a registration and login whose protocol messages never reveal the password to the server.</p>
    </div>
    <aside class="cl-hero-why" aria-label="Why it matters">
      <span class="cl-hero-why-label">WHY IT MATTERS</span>
      <p class="cl-hero-why-text">Breaches leak billions of reused credentials every year. OPAQUE keeps plaintext passwords and conventional password hashes out of the database, while forcing an attacker who steals both a record and its OPRF key to begin a per-user offline guessing attack.</p>
    </aside>
  `;

  const themeToggle = document.createElement('button');
  themeToggle.type = 'button';
  themeToggle.className = 'theme-toggle';

  const updateThemeToggle = (current: string) => {
    const next = current === 'dark' ? 'light' : 'dark';
    const icon = next === 'light' ? '☀️' : '🌙';
    themeToggle.innerHTML = `<span aria-hidden="true">${icon}</span>`;
    themeToggle.setAttribute('aria-label', `Switch to ${next} theme`);
  };

  updateThemeToggle(document.documentElement.getAttribute('data-theme') || 'dark');

  themeToggle.onclick = () => {
    const current = document.documentElement.getAttribute('data-theme') || 'dark';
    const next = current === 'dark' ? 'light' : 'dark';
    document.documentElement.setAttribute('data-theme', next);
    localStorage.setItem('cv-theme', next);
    updateThemeToggle(next);
  };
  header.appendChild(themeToggle);
  header.insertAdjacentHTML(
    'afterend',
    `<aside class="challenge-callout" aria-label="Student challenge">
      <a href="#challenge">🎯 Challenge — write your own attack in Python and measure it →</a>
    </aside>`
  );

  // Exhibit 3 registers first in the DOM-independent sense, but visual order is
  // 1..5. Exhibits 1 and 4 subscribe to the shared session, so registering in
  // Exhibit 3 lights them up with real data.
  main.appendChild(createProtocolMap());
  main.appendChild(createExhibit1());
  main.appendChild(createExhibit2());
  main.appendChild(createExhibit3());
  main.appendChild(createExhibit4());
  main.appendChild(createExhibit5());

  // Delegated toggle for every inline tappable jargon term across the exhibits.
  wireTerms(main);

  // If the page loaded already pointing at the login tab, honor it after render.
  if (location.hash === '#exhibit-login') {
    window.dispatchEvent(new HashChangeEvent('hashchange'));
  }

  openChallenge();
  wireExhibitStrip();
}

/**
 * The exhibit strip in index.html links to every exhibit and to the Challenge. The exhibits did not exist yet when
 * the browser read a link such as #exhibit-breach, so go to the exhibit now; and mark the link of the part being read.
 */
function wireExhibitStrip(): void {
  const links = Array.from(document.querySelectorAll<HTMLAnchorElement>('nav.exhibit-strip a.exhibit-strip-item'));
  const targets = links.map(link => document.getElementById(link.hash.slice(1)));
  const linked = targets.find(target => target && target.id !== 'challenge' && `#${target.id}` === location.hash);
  linked?.scrollIntoView({ block: 'start' });

  const markCurrent = (): void => {
    // A part is current from the moment its top reaches the line just under the sticky top bar. Above the first
    // exhibit, where the strip itself is in view, the mark stays on the part that was read last.
    let current = -1;
    targets.forEach((target, i) => {
      if (target && target.getBoundingClientRect().top <= 100) current = i;
    });
    if (current < 0) return;
    links.forEach((link, i) => {
      if (i === current) link.setAttribute('aria-current', 'true');
      else link.removeAttribute('aria-current');
    });
  };
  markCurrent();
  window.addEventListener('scroll', markCurrent, { passive: true });
}

/** Mount the student Challenge after the exhibits, so that links to it land at the right place. */
function openChallenge(): void {
  const challenge = document.getElementById('challenge');
  if (!challenge) return;
  mountOpaqueChallenge(challenge);

  // Earlier Challenge links in the Crypto Lab catalog used these two names.
  const openOldLinks = (): void => {
    if (location.hash !== '#student-adversary' && location.hash !== '#attack-challenge') return;
    history.replaceState(null, '', `${location.pathname}${location.search}#challenge`);
    challenge.scrollIntoView({ block: 'start' });
  };
  openOldLinks();
  window.addEventListener('hashchange', openOldLinks);
}

document.addEventListener('DOMContentLoaded', initApp);
