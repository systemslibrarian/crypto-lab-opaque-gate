import { createHash, createHmac } from 'node:crypto';
import { readFileSync } from 'node:fs';
import type { StudentGame, WireValue } from 'crypto-lab-hidden-bit/experiments';
import { describe, expect, it, vi } from 'vitest';
import {
  BATCH_LIMIT,
  EVALUATION_LIMIT,
  INFO_LIMIT,
  PASSWORD_LIMIT,
  WORDS,
  createOfflineGuessingChallenge,
  explainGuess,
  passwordLogsIn,
  randomPlan,
  registerAccount,
  type AccountPlan,
  type GuessingExercise
} from '../src/challenge/offline-guessing';

/** Published values and one example game, all made without this lab's code. See `computed_with`. */
const fixture = JSON.parse(
  readFileSync(new URL('../python/fixtures/offline-guessing.json', import.meta.url), 'utf8'),
  (_, value) => (value && typeof value === 'object' && '__bytes__' in value ? unhex(value.__bytes__) : value)
) as {
  rfc9497: { key: string; vectors: { input: string; output: string }[] };
  rfc9807: Record<
    'section' | 'password' | 'oprf_key' | 'oprf_output' | 'randomized_password' | 'masking_key' | 'envelope'
    | 'envelope_nonce' | 'server_public_key' | 'client_public_key' | 'server_identity' | 'client_identity',
    string
  >[];
  game: Record<
    'username' | 'password' | 'oprf_key' | 'server_private_key' | 'server_public_key' | 'envelope_nonce'
    | 'client_public_key' | 'masking_key' | 'envelope' | 'other_key' | 'other_key_output',
    string
  > & { oprf_outputs: Record<string, string> };
  rules: {
    answers: { case: string; answer: unknown; title: string | null }[];
    calls: { method: 'info' | 'oprf'; arguments: unknown[]; answered: boolean }[];
  };
};
const { game: sample, rules } = fixture;

const EXERCISES: readonly GuessingExercise[] = ['with-oprf-key', 'without-oprf-key'];
const plan: AccountPlan = {
  username: sample.username,
  password: sample.password,
  oprfKey: unhex(sample.oprf_key),
  serverPrivateKey: unhex(sample.server_private_key),
  serverPublicKey: unhex(sample.server_public_key),
  envelopeNonce: unhex(sample.envelope_nonce)
};

function unhex(text: string): Uint8Array {
  return Uint8Array.from(Buffer.from(text, 'hex'));
}
const hex = (bytes: Uint8Array): string => Buffer.from(bytes).toString('hex');
const text = (value: string): Uint8Array => new TextEncoder().encode(value);

interface Facts {
  words: string[];
  server_public_key: Uint8Array;
  record: Record<'client_public_key' | 'masking_key' | 'envelope', Uint8Array>
    & { credential_identifier: string; oprf_key: Uint8Array | null };
}
const info = async (game: StudentGame<string>): Promise<Facts> => await game.oracles.info([]) as unknown as Facts;
const oprf = async (game: StudentGame<string>, key: Uint8Array, words: readonly string[]): Promise<Uint8Array[]> =>
  await game.oracles.oprf([key, words]) as Uint8Array[];

/** The formulas that the page gives to the student, written with Node's own HMAC. */
const hmac = (key: Uint8Array, ...parts: Uint8Array[]): Uint8Array =>
  parts.reduce((mac, part) => mac.update(part), createHmac('sha256', key)).digest();
const expand = (key: Uint8Array, ...label: Uint8Array[]): Uint8Array => hmac(key, ...label, Uint8Array.of(1));
const randomizedPassword = (output: Uint8Array): Uint8Array => hmac(new Uint8Array(0), output, output);
const maskingKey = (output: Uint8Array): Uint8Array => expand(randomizedPassword(output), text('MaskingKey'));

/** The attack of the worked solution: test every word on the masking key in the record. */
async function solve(game: StudentGame<string>, key?: Uint8Array): Promise<string> {
  const { record, words } = await info(game);
  const outputs = await oprf(game, key ?? record.oprf_key!, words);
  return words.find((_, index) => hex(maskingKey(outputs[index]!)) === hex(record.masking_key)) ?? 'not found';
}
const finish = async (game: StudentGame<string>, answer: unknown) => game.finish(game.parseResult(answer));

describe('Offline guessing Challenge', { timeout: 60_000 }, () => {
  it('pins the word list, the limits and the values that a program receives', async () => {
    expect(WORDS).toHaveLength(50);
    expect(new Set(WORDS).size).toBe(50);
    for (const word of WORDS) expect(word).toMatch(/^[a-z0-9]{9,12}$/);
    expect([BATCH_LIMIT, EVALUATION_LIMIT, INFO_LIMIT, PASSWORD_LIMIT]).toEqual([50, 100, 8, 64]);
    for (const exercise of EXERCISES) {
      const game = await createOfflineGuessingChallenge(exercise, { plan });
      expect(Object.keys(game.oracles)).toEqual(['info', 'oprf']);
      expect(await info(game)).toEqual({
        words: WORDS,
        server_public_key: unhex(sample.server_public_key),
        record: {
          credential_identifier: 'patron-a1b2c3',
          client_public_key: unhex(sample.client_public_key),
          masking_key: unhex(sample.masking_key),
          envelope: unhex(sample.envelope),
          oprf_key: exercise === 'with-oprf-key' ? unhex(sample.oprf_key) : null
        }
      });
    }
  });

  it('gives the OPRF outputs of RFC 9497 and of the outside tools', async () => {
    const published = await createOfflineGuessingChallenge('with-oprf-key', { plan });
    const inputs = fixture.rfc9497.vectors.map(({ input }) => new TextDecoder().decode(unhex(input)));
    expect((await oprf(published, unhex(fixture.rfc9497.key), inputs)).map(hex))
      .toEqual(fixture.rfc9497.vectors.map(({ output }) => output));
    const words = Object.keys(sample.oprf_outputs);
    expect((await oprf(published, unhex(sample.oprf_key), words)).map(hex)).toEqual(Object.values(sample.oprf_outputs));
    expect(hex((await oprf(published, unhex(sample.other_key), [sample.password]))[0]!)).toBe(sample.other_key_output);
    // The same word and key always give the same output, although the blinding is random.
    expect((await oprf(published, unhex(sample.oprf_key), [words[0]!, words[0]!])).map(hex))
      .toEqual([sample.oprf_outputs[words[0]!], sample.oprf_outputs[words[0]!]]);
  });

  it('tells the student formulas that make the published records of RFC 9807', async () => {
    for (const row of fixture.rfc9807) {
      const game = await createOfflineGuessingChallenge('with-oprf-key', { plan });
      const [output] = await oprf(game, unhex(row.oprf_key), [row.password]);
      expect(hex(output!), row.section).toBe(row.oprf_output);
      expect(hex(randomizedPassword(output!)), row.section).toBe(row.randomized_password);
      expect(hex(maskingKey(output!)), row.section).toBe(row.masking_key);
      const nonce = unhex(row.envelope_nonce);
      const server = unhex(row.server_public_key);
      const named = (name: string, key: Uint8Array): Uint8Array[] => {
        const value = name ? text(name) : key;
        return [Uint8Array.of(0, value.length), value];
      };
      const tag = hmac(
        expand(randomizedPassword(output!), nonce, text('AuthKey')),
        nonce, server, ...named(row.server_identity, server), ...named(row.client_identity, unhex(row.client_public_key))
      );
      expect(row.envelope_nonce + hex(tag), row.section).toBe(row.envelope);
    }
  });

  it('is won by the attack with the stolen key in fresh games, and never with another key', async () => {
    for (let trial = 0; trial < 3; trial += 1) {
      const game = await createOfflineGuessingChallenge('with-oprf-key');
      expect(await finish(game, await solve(game))).toMatchObject({ won: true, title: 'Password recovered' });
    }
    for (const exercise of EXERCISES) {
      const control = await createOfflineGuessingChallenge(exercise);
      const answer = await solve(control, createHash('sha256').update('a key of our own').digest());
      expect(answer).toBe('not found');
      expect(await finish(control, answer)).toMatchObject({ won: false, title: 'This text is not on the word list' });
    }
  });

  it('makes a new user, password, OPRF key, server key and envelope nonce for every game', async () => {
    const plans = Array.from({ length: 100 }, randomPlan);
    for (const { username, password } of plans) {
      expect(username).toMatch(/^patron-[0-9a-f]{6}$/);
      expect(WORDS).toContain(password);
    }
    // 100 draws hit fewer than 25 of the 50 words with probability below 10^-15.
    expect(new Set(plans.map(({ password }) => password)).size).toBeGreaterThanOrEqual(25);
    expect(new Set(plans.map(({ username }) => username)).size).toBeGreaterThan(95);
    for (const name of ['oprfKey', 'serverPrivateKey', 'serverPublicKey'] as const) {
      expect(new Set(plans.map(choices => hex(choices[name]))).size, name).toBe(100);
    }
    expect(plans.every(choices => choices.envelopeNonce === undefined)).toBe(true);
    const { envelopeNonce: _, ...withoutNonce } = plan;
    const [first, second] = [await registerAccount(withoutNonce), await registerAccount(withoutNonce)];
    expect(hex(first.record.envelope)).not.toBe(hex(second.record.envelope));
    const facts = await Promise.all([0, 1].map(async () => info(await createOfflineGuessingChallenge('with-oprf-key'))));
    expect(hex(facts[0]!.record.masking_key)).not.toBe(hex(facts[1]!.record.masking_key));
  });

  it('gives every word of the list the same chance', () => {
    // Replace only the random byte that picks the word. The first six values would favour some words, so they are skipped.
    const real = crypto.getRandomValues.bind(crypto);
    const bytes = [250, 251, 252, 253, 254, 255, ...Array(250).keys()];
    const spy = vi.spyOn(crypto, 'getRandomValues').mockImplementation(array => {
      if (array!.byteLength !== 1) return real(array as Uint8Array<ArrayBuffer>) as typeof array;
      (array as unknown as Uint8Array)[0] = bytes.shift()!;
      return array;
    });
    try {
      const passwords = Array.from({ length: 250 }, () => randomPlan().password);
      expect(bytes).toEqual([]);
      for (const word of WORDS) expect(passwords.filter(password => password === word), word).toHaveLength(5);
    } finally {
      spy.mockRestore();
    }
  });

  it('counts a password as right only when it completes a login as this user', async () => {
    const account = await registerAccount(plan);
    expect(hex(account.record.envelope)).toBe(sample.envelope);
    expect(await passwordLogsIn(sample.password, account)).toBe(true);
    for (const password of ['library2026', 'tenthpage10', 'not found', sample.password.toUpperCase(), `${sample.password} `]) {
      expect(await passwordLogsIn(password, account), password).toBe(false);
    }
    // The right password does not log in with the record of another user, or with a changed record.
    const other = await registerAccount({ ...plan, password: 'library2026' });
    expect(await passwordLogsIn(sample.password, { ...account, record: other.record })).toBe(false);
    expect(await passwordLogsIn('library2026', { ...account, record: other.record })).toBe(true);
    expect(await passwordLogsIn(sample.password, { ...account, username: 'patron-000000' })).toBe(false);
    const envelope = account.record.envelope.slice();
    envelope[63]! ^= 1;
    const maskingKey = account.record.maskingKey.slice();
    maskingKey[31]! ^= 1;
    for (const changed of [{ envelope }, { maskingKey }, { clientPublicKey: account.serverPublicKey }, { oprfKey: unhex(sample.other_key) }]) {
      const record = { ...account.record, ...changed };
      expect(await passwordLogsIn(sample.password, { ...account, record }), Object.keys(changed)[0]).toBe(false);
    }
  });

  it('says in plain words what happened', async () => {
    const account = await registerAccount(plan);
    const won = { answer: 'shelfmark41', won: true, evaluations: 50 };
    expect(explainGuess(won, 'with-oprf-key', account)).toEqual({
      title: 'Password recovered',
      detail: '“shelfmark41” logs in as patron-a1b2c3 on the lab’s own server. OPRF evaluations in this game: 50.'
    });
    expect(explainGuess({ ...won, evaluations: 0 }, 'without-oprf-key', account)).toEqual({
      title: 'The guess was right',
      detail: '“shelfmark41” logs in as patron-a1b2c3. Without the OPRF key your program could not test it first, so this was luck. A guess is right in about 1 of 50 games. OPRF evaluations in this game: 0.'
    });
    for (const exercise of EXERCISES) {
      expect(explainGuess({ answer: 'not found', won: false, evaluations: 7 }, exercise, account)).toEqual({
        title: 'This text is not on the word list',
        detail: 'You returned “not found”. Every password in this game is on the list. The password of patron-a1b2c3 was “shelfmark41”. OPRF evaluations in this game: 7.'
      });
      expect(explainGuess({ answer: 'library2026', won: false, evaluations: 7 }, exercise, account)).toEqual({
        title: 'Wrong password',
        detail: '“library2026” does not log in as patron-a1b2c3. The password was “shelfmark41”. OPRF evaluations in this game: 7.'
      });
    }
  });

  it('decides unusual answers as the table of rules says', async () => {
    for (const row of rules.answers) {
      const game = await createOfflineGuessingChallenge('with-oprf-key', { plan });
      if (row.title === null) {
        expect(() => game.parseResult(row.answer), row.case).toThrow(/^(The password that )?recover\(oracle\) (returns )?must/);
      } else {
        const { title, won } = await finish(game, row.answer);
        expect({ title, won }, row.case).toEqual({ title: row.title, won: row.title === 'Password recovered' });
      }
    }
    const game = await createOfflineGuessingChallenge('with-oprf-key', { plan });
    expect(() => game.parseResult(text(sample.password))).toThrow(/returned bytes. Add \.decode\(\)/);
    expect(() => game.parseResult('')).toThrow('The password that recover(oracle) returns must be text with 1 to 64 characters.');
  });

  it('decides unusual calls as the table of rules says, and a broken rule ends the game', async () => {
    for (const row of rules.calls) {
      const game = await createOfflineGuessingChallenge('with-oprf-key', { plan });
      // As the page sends them: one argument as itself, several as a list.
      const call = game.oracles[row.method]!((row.arguments.length === 1 ? row.arguments[0] : row.arguments) as WireValue);
      const name = `${row.method} ${JSON.stringify(row.arguments).slice(0, 80)}`;
      if (row.answered) {
        await expect(call, name).resolves.toBeTruthy();
      } else {
        await expect(call, name).rejects.toThrow(row.method === 'info' ? /nothing between the parentheses/ : /key|word/);
        await expect(game.oracles.info([]), name).rejects.toThrow(/ended/);
        await expect(game.finish(sample.password), name).rejects.toThrow(/ended/);
      }
    }
  });

  it('names the mistake in a wrong call', async () => {
    const [key, word] = [plan.oprfKey, sample.password];
    for (const [call, says] of [
      [[key, word], 'oracle.oprf needs a key and then a list of words: oracle.oprf(key, words).'],
      [[key, []], 'oracle.oprf takes 1 to 50 words in one call, and you sent 0.'],
      [[key, Array(51).fill(word)], 'oracle.oprf takes 1 to 50 words in one call, and you sent 51.'],
      [[key, ['']], 'Each word must be text with 1 to 64 characters.'],
      [[null, [word]], 'The key is None. When the OPRF key was not stolen, info["record"]["oprf_key"] is None, and there is no key to use.'],
      [[key.slice(1), [word]], 'The key must be 32 bytes.'],
      [[[...key], [word]], 'The key must be 32 bytes.'],
      [[new Uint8Array(32), [word]], 'The key is not a valid P-256 key. As a number it must be at least 1 and smaller than the order of the curve. For a random key, use secrets.token_bytes(32).']
    ] as const) {
      const game = await createOfflineGuessingChallenge('without-oprf-key', { plan });
      await expect(game.oracles.oprf(call as WireValue)).rejects.toThrow(says);
    }
  });

  it('allows 8 calls to info() and 100 words in one game', async () => {
    const reading = await createOfflineGuessingChallenge('with-oprf-key', { plan });
    for (let call = 0; call < 8; call += 1) await info(reading);
    await expect(info(reading)).rejects.toThrow(/at most 8 calls/);

    // Calls to info() do not use up any of the 100 words.
    const busy = await createOfflineGuessingChallenge('with-oprf-key', { plan });
    for (let call = 0; call < 8; call += 1) await info(busy);
    await oprf(busy, plan.oprfKey, WORDS);
    await oprf(busy, plan.oprfKey, WORDS.slice(0, 49));
    await oprf(busy, plan.oprfKey, ['one more']);
    await expect(oprf(busy, plan.oprfKey, ['one too many'])).rejects.toThrow(/allows 100 queries in total.*with 1 input brings your total to 101/);
  });

  it('records the verdict, the password and the number of OPRF evaluations', async () => {
    const game = await createOfflineGuessingChallenge('with-oprf-key', { plan });
    await info(game);
    await oprf(game, plan.oprfKey, WORDS.slice(0, 5));
    await oprf(game, plan.oprfKey, ['one word']);
    const outcome = await finish(game, sample.password);
    expect(outcome.detail).toContain('OPRF evaluations in this game: 6.');
    expect(outcome.record).toEqual({
      exercise: 'with-oprf-key',
      username: 'patron-a1b2c3',
      password: 'shelfmark41',
      returned_password: 'shelfmark41',
      logs_in: true,
      oprf_key_stolen: true,
      oprf_evaluations: 6
    });
    const lost = await createOfflineGuessingChallenge('without-oprf-key', { plan });
    expect((await finish(lost, 'library2026')).record).toMatchObject({
      exercise: 'without-oprf-key', returned_password: 'library2026', logs_in: false, oprf_key_stolen: false, oprf_evaluations: 0
    });
  });
});
