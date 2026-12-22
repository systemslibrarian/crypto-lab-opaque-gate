/**
 * Challenge game: find one invented user's password with a stolen registration record.
 *
 * Every game registers a new user with the lab's own register(). The password comes from a public
 * list of 50 invented words. The student's program gets what a breach would hand out: the record
 * and the server's public key. In the first exercise the record includes the user's OPRF key. In
 * the second exercise that key was not stolen. The answer is judged by one complete login with the
 * lab's own client and server. Nothing here re-implements the protocol.
 */

import {
  createBudgetedGame,
  type KitJudgement,
  type StudentGame,
  type WireValue
} from 'crypto-lab-hidden-bit/experiments';

import wordList from '../../python/wordlist.txt?raw';
import { clientLoginStep1, clientLoginStep3, serverFinalize, serverLoginStep2 } from '../ake';
import { register, type RegistrationRecord } from '../envelope';
import { Nsk, assertP256SecretKey, ctEqual, generateKeyPair, stretchIdentity } from '../kdf';
import { generateOprfKey, oprfBlind, oprfBlindEvaluate, oprfFinalize } from '../oprf';

export type GuessingExercise = 'with-oprf-key' | 'without-oprf-key';

/** Every password in the game is one of these. The Python kit reads the same file. */
export const WORDS: readonly string[] = wordList.trim().split(/\r?\n/);
/** Words in one call of oprf(): enough for the whole list. */
export const BATCH_LIMIT = 50;
/** Words in all calls of oprf() in one game. The limit only keeps the page fast. */
export const EVALUATION_LIMIT = 100;
/** `oracle.info()` is free and always returns the same values within one game. */
export const INFO_LIMIT = 8;
export const PASSWORD_LIMIT = 64;

/**
 * The game leaves out the key stretching, as the RFC 9807 test vectors do. The exhibits use scrypt,
 * and 50 guesses with it would not fit into the time of one game.
 */
const GAME_STRETCH = stretchIdentity;

/** The random choices of one game. */
export interface AccountPlan {
  readonly username: string;
  readonly password: string;
  readonly oprfKey: Uint8Array;
  readonly serverPrivateKey: Uint8Array;
  readonly serverPublicKey: Uint8Array;
  /** Tests can fix this value. Without it, register() makes a random one. */
  readonly envelopeNonce?: Uint8Array;
}

/** A registered user: the choices above and the record that the server stores. */
export interface Account extends AccountPlan {
  readonly record: RegistrationRecord;
}

export interface GuessResult {
  readonly answer: string;
  /** The win condition: this password logs in as the user. */
  readonly won: boolean;
  /** Words that the program evaluated with oprf(). */
  readonly evaluations: number;
}

/** A whole number from 0 to size - 1. Every value is equally likely (size is at most 256). */
function randomIndex(size: number): number {
  const usable = 256 - (256 % size);
  for (;;) {
    const byte = crypto.getRandomValues(new Uint8Array(1))[0]!;
    if (byte < usable) return byte % size;
  }
}

export function randomPlan(): AccountPlan {
  const tail = Array.from(crypto.getRandomValues(new Uint8Array(3)), byte => byte.toString(16).padStart(2, '0'));
  const server = generateKeyPair();
  return {
    username: `patron-${tail.join('')}`,
    password: WORDS[randomIndex(WORDS.length)]!,
    oprfKey: generateOprfKey().oprfPrivate,
    serverPrivateKey: server.secretKey,
    serverPublicKey: server.publicKey
  };
}

/** Register the user with the lab's own code. */
export async function registerAccount(plan: AccountPlan): Promise<Account> {
  const { record } = await register(plan.password, plan.username, plan.oprfKey, plan.serverPublicKey, {
    stretchFn: GAME_STRETCH,
    envelopeNonce: plan.envelopeNonce
  });
  return { ...plan, record };
}

/** F(key, word) for one word: blind, evaluate and unblind, as in Exhibit 2. */
function oprfOutput(key: Uint8Array, word: string): Uint8Array {
  const input = new TextEncoder().encode(word);
  const { blind, blinded } = oprfBlind(input);
  return oprfFinalize(input, blind, oprfBlindEvaluate(key, blinded));
}

/** The win condition: one complete login (KE1, KE2, KE3) with this password succeeds. */
export async function passwordLogsIn(password: string, account: Account): Promise<boolean> {
  const { ke1, clientState } = await clientLoginStep1(password, account.username, { stretchFn: GAME_STRETCH });
  const { ke2, serverState } = await serverLoginStep2(
    ke1, account.record, account.serverPrivateKey, account.serverPublicKey
  );
  try {
    const { ke3, sessionKey } = await clientLoginStep3(ke2, clientState);
    return ctEqual(await serverFinalize(ke3, serverState), sessionKey);
  } catch {
    // With a wrong password the lab's client cannot read the record, and it stops the login.
    return false;
  }
}

/** Say in plain words what happened. */
export function explainGuess(
  result: GuessResult,
  exercise: GuessingExercise,
  account: Account
): { readonly title: string; readonly detail: string } {
  const { username, password } = account;
  const count = `OPRF evaluations in this game: ${result.evaluations}.`;
  if (result.won) {
    return exercise === 'with-oprf-key'
      ? {
          title: 'Password recovered',
          detail: `“${result.answer}” logs in as ${username} on the lab’s own server. ${count}`
        }
      : {
          title: 'The guess was right',
          detail: `“${result.answer}” logs in as ${username}. Without the OPRF key your program could not test it first, so this was luck. A guess is right in about 1 of ${WORDS.length} games. ${count}`
        };
  }
  if (!WORDS.includes(result.answer)) {
    return {
      title: 'This text is not on the word list',
      detail: `You returned “${result.answer}”. Every password in this game is on the list. The password of ${username} was “${password}”. ${count}`
    };
  }
  return {
    title: 'Wrong password',
    detail: `“${result.answer}” does not log in as ${username}. The password was “${password}”. ${count}`
  };
}

function readText(value: unknown, name: string): string {
  if (typeof value !== 'string' || value.length < 1 || value.length > PASSWORD_LIMIT) {
    throw new Error(`${name} must be text with 1 to ${PASSWORD_LIMIT} characters.`);
  }
  return value;
}

function readOprfCall(argument: unknown): { readonly key: Uint8Array; readonly words: readonly string[] } {
  if (!Array.isArray(argument) || argument.length !== 2 || !Array.isArray(argument[1])) {
    throw new Error('oracle.oprf needs a key and then a list of words: oracle.oprf(key, words).');
  }
  const [key, list] = argument as [unknown, unknown[]];
  if (list.length < 1 || list.length > BATCH_LIMIT) {
    throw new Error(`oracle.oprf takes 1 to ${BATCH_LIMIT} words in one call, and you sent ${list.length}.`);
  }
  const words = list.map(word => readText(word, 'Each word'));
  if (key === null) {
    throw new Error('The key is None. When the OPRF key was not stolen, info["record"]["oprf_key"] is None, and there is no key to use.');
  }
  if (!(key instanceof Uint8Array) || key.length !== Nsk) {
    throw new Error(`The key must be ${Nsk} bytes.`);
  }
  try {
    assertP256SecretKey('The key', key);
  } catch {
    throw new Error('The key is not a valid P-256 key. As a number it must be at least 1 and smaller than the order of the curve. For a random key, use secrets.token_bytes(32).');
  }
  return { key, words };
}

function readAnswer(raw: unknown): string {
  if (raw instanceof Uint8Array) {
    throw new Error('recover(oracle) must return the password as text (str), but it returned bytes. Add .decode() to turn bytes into text.');
  }
  return readText(raw, 'The password that recover(oracle) returns');
}

export interface OfflineGuessingOptions {
  /** Fixed choices for tests. Real games always make new random ones. */
  readonly plan?: AccountPlan;
}

/** One fresh game for the browser Challenge. */
export async function createOfflineGuessingChallenge(
  exercise: GuessingExercise,
  options: OfflineGuessingOptions = {}
): Promise<StudentGame<string>> {
  const account = await registerAccount(options.plan ?? randomPlan());
  const { record } = account;
  const info: WireValue = {
    words: WORDS,
    server_public_key: account.serverPublicKey,
    record: {
      credential_identifier: record.credentialIdentifier,
      client_public_key: record.clientPublicKey,
      masking_key: record.maskingKey,
      envelope: record.envelope,
      oprf_key: exercise === 'with-oprf-key' ? record.oprfKey : null
    }
  };

  return createBudgetedGame<string>({
    budget: EVALUATION_LIMIT,
    publicLimit: INFO_LIMIT,
    methods: {
      info: {
        counted: false,
        run(argument: unknown): WireValue {
          const empty = argument === null || argument === undefined || (Array.isArray(argument) && argument.length === 0);
          if (!empty) throw new Error('Call oracle.info() with nothing between the parentheses.');
          return info;
        }
      },
      oprf: {
        counted: true,
        cost: argument => readOprfCall(argument).words.length,
        run(argument: unknown): WireValue {
          const { key, words } = readOprfCall(argument);
          return words.map(word => oprfOutput(key, word));
        }
      }
    },
    parseResult: readAnswer,
    async judge(answer, log): Promise<KitJudgement> {
      const calls = log.filter(entry => entry.method === 'oprf');
      const result: GuessResult = {
        answer,
        won: await passwordLogsIn(answer, account),
        evaluations: calls.reduce((sum, entry) => sum + (entry.output as readonly WireValue[]).length, 0)
      };
      return {
        won: result.won,
        ...explainGuess(result, exercise, account),
        record: {
          exercise,
          username: account.username,
          password: account.password,
          returned_password: answer,
          logs_in: result.won,
          oprf_key_stolen: exercise === 'with-oprf-key',
          oprf_evaluations: result.evaluations
        }
      };
    }
  });
}
