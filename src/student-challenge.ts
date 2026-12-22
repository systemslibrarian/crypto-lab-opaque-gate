import 'crypto-lab-hidden-bit/experiments/style.css';
import {
  mountStudentWorkspace,
  type StudentExercise,
  type StudentWorkspace
} from 'crypto-lab-hidden-bit/experiments';

import withKeySolution from '../python/solutions/with_oprf_key.py?raw';
import withoutKeySolution from '../python/solutions/without_oprf_key.py?raw';
import withKeyStarter from '../python/starters/with_oprf_key.py?raw';
import withoutKeyStarter from '../python/starters/without_oprf_key.py?raw';
import {
  BATCH_LIMIT,
  EVALUATION_LIMIT,
  INFO_LIMIT,
  WORDS,
  createOfflineGuessingChallenge
} from './challenge/offline-guessing';

/** The shared panel can also run JavaScript. This lab offers Python only, so this is never shown. */
const UNUSED_JAVASCRIPT = 'async function attack() { return ""; }';

const SUCCESS = `Success is the share of fresh games you won. A game counts as won only when the password you returned logs in as the user. One guess from the list is right in 1 game out of ${WORDS.length} on average, which is 2%. The result is about this lab’s server and its list of ${WORDS.length} invented passwords. It does not say how safe a real password is.`;

const INPUT_HINT = 'Return the password as text (str, not bytes), exactly as it is written in the word list.';

const OPRF_API = 'oracle.oprf(key, words) takes a 32-byte key and a list of words. It returns a list with one 32-byte OPRF output for each word. This helper only does the P-256 arithmetic, which Python does not have. It is not the server, and it does not know the user’s key.';

const WITH_KEY_API = `def recover(oracle) -> str. oracle.info() returns a dictionary with "words", "server_public_key" and "record". The record is a dictionary with "credential_identifier" (the user name), "client_public_key", "masking_key", "envelope" and "oprf_key". ${OPRF_API}`;

const WITHOUT_KEY_API = `def recover(oracle) -> str. oracle.info() returns the same dictionary as in the first exercise, but "oprf_key" in the record is None. ${OPRF_API} You can give it a key of your own, for example secrets.token_bytes(32).`;

const BUDGET = `oracle.oprf() evaluates at most ${EVALUATION_LIMIT} words in one game and at most ${BATCH_LIMIT} words in one call. This limit only keeps the page fast. A real attacker who has the key works on their own computer, without a limit. oracle.info() is free, up to ${INFO_LIMIT} calls.`;

const RECORD_NOTES = [
  'HKDF makes keys from secret data in two steps, Extract and Expand. The starter has one function for each step.',
  'randomized_password = HKDF-Extract with an empty salt. The data is the OPRF output, followed by the stretched OPRF output. This game has no stretching, so the data is the OPRF output twice.',
  'masking_key = HKDF-Expand of randomized_password with the label MaskingKey, 32 bytes.',
  'envelope = a 32-byte nonce, followed by a 32-byte tag. The key of the tag also comes from randomized_password.',
  'Why no stretching: the exhibits above use scrypt, which makes every guess slow on purpose. A whole list would then not fit into the 4 seconds that one game may take.'
];

const RECORD_LINK = {
  href: 'https://doi.org/10.17487/RFC9807',
  label: 'RFC 9807: section 4.1.2 shows how the record is made, and section 10.11 describes this attack'
};

export const withOprfKey: StudentExercise<string> = {
  id: 'opaque-with-oprf-key',
  label: 'Find the password with the stolen OPRF key',
  description:
    'The attacker has stolen one user’s record, and the user’s OPRF key is in it. This is Attack 2 from Exhibit 4, but now you write it.',
  inputHint: INPUT_HINT,
  apiHint: WITH_KEY_API,
  metric: { kind: 'recovery', explanation: SUCCESS },
  card: {
    construction:
      'The lab’s own registration (RFC 9807, P256-SHA256). The OPRF turns the password and the user’s secret OPRF key into a 32-byte OPRF output. Every other secret value of the user is made from this output.',
    game: 'You receive one stolen record and the word list. Find the word that is this user’s password. The server does not take part, so it sees none of your guesses.',
    budget: BUDGET,
    predict: `Before you run anything, decide how many OPRF evaluations you need to test all ${WORDS.length} words. Then decide which value in the record tells you that a word is right.`,
    notes: RECORD_NOTES,
    links: [
      RECORD_LINK,
      { href: 'https://doi.org/10.17487/RFC9497', label: 'RFC 9497, section 3.3.1: whoever knows the key and the input can compute the OPRF output' }
    ]
  },
  starter: UNUSED_JAVASCRIPT,
  python: { starter: withKeyStarter, apiHint: WITH_KEY_API },
  worked: {
    source: UNUSED_JAVASCRIPT,
    pythonSource: withKeySolution,
    title: 'Make the masking key for every word',
    prediction: 'Every fresh game is won: 100% success.',
    explanation:
      'The OPRF key is the only secret that the server adds to the password. With this key you can do all the steps of the user’s computer for every word. The right word gives the masking key that is in the record, and every other word gives a different one. The tag in the envelope works as a test too. The server never saw a guess, so it could not count your guesses or lock the account. Stretching with scrypt makes each guess slower, but it does not stop the attack. A long random password would not be on any list. The second exercise shows what changes when the OPRF key was not stolen.'
  },
  createGame: () => createOfflineGuessingChallenge('with-oprf-key')
};

export const withoutOprfKey: StudentExercise<string> = {
  id: 'opaque-without-oprf-key',
  label: 'Try it without the OPRF key',
  description:
    'The same kind of record was stolen, but the OPRF key was kept in another place and is not in it. Find out what an attacker can still do with the rest of the record.',
  inputHint: INPUT_HINT,
  apiHint: WITHOUT_KEY_API,
  metric: { kind: 'recovery', explanation: SUCCESS },
  card: {
    construction:
      'The same registration, the same word list and the same record fields. Only the OPRF key is missing: record["oprf_key"] is None.',
    game: 'Find the user’s password, as before. You win when the word you return logs in as the user.',
    budget: BUDGET,
    predict:
      'Before you run anything, decide how often your program from the first exercise wins when you give it a random key. Then decide how often the best possible program can win in 100 games.',
    notes: RECORD_NOTES,
    links: [
      { href: 'https://doi.org/10.17487/RFC9807', label: 'RFC 9807, section 10.11: the OPRF key acts as the secret salt' },
      { href: 'https://doi.org/10.17487/RFC9497', label: 'RFC 9497, section 3.3.1: the function Evaluate needs the private key and the input' }
    ]
  },
  starter: UNUSED_JAVASCRIPT,
  python: { starter: withoutKeyStarter, apiHint: WITHOUT_KEY_API },
  worked: {
    source: UNUSED_JAVASCRIPT,
    pythonSource: withoutKeySolution,
    title: 'The same attack finds nothing, so only a guess is left',
    prediction: `About 1 of ${WORDS.length} games is won: 2% success. In 10 games you will usually see 0 wins, and sometimes 1.`,
    explanation:
      'To test a word you need its OPRF output under the user’s own key. With any other key, even the right password gives a wrong masking key, so your program cannot see that the word was right. Trying all keys is not possible, because there are about 2^256 of them. So the program can only guess one word. This does not make the weak password strong. An attacker can still try to log in at the server, word by word. But there the server sees every attempt and can limit them.'
  },
  createGame: () => createOfflineGuessingChallenge('without-oprf-key')
};

const QUICK_REFERENCE =
  'Keep the name <code>recover</code> and its parameter <code>oracle</code>. <code>recover(oracle)</code> returns one word of the list as text (<code>str</code>), not as bytes.';

export function mountOpaqueChallenge(panel: HTMLElement): StudentWorkspace {
  panel.classList.add('student-workspace');
  return mountStudentWorkspace(panel, {
    exercises: [withOprfKey, withoutOprfKey],
    kind: 'Recover',
    level: 'Advanced',
    heading: 'Challenge',
    kicker: 'STUDENT-WRITTEN PYTHON',
    goal: 'Find a user’s password from a stolen OPAQUE record, and then find out why the attacker needs the OPRF key.',
    intro:
      `In an offline dictionary attack, an attacker tests every word of a list on stolen data, without asking the server. Attack 2 in Exhibit 4 did this with a few passwords and your own record. Now you write the attack in Python for a list of ${WORDS.length} words. In the first exercise the attacker also has the user’s OPRF key. In the second exercise the attacker does not have it.`,
    rules: `Every game registers a new invented user with a new OPRF key. The password is one word from a public list of ${WORDS.length}, and every word is equally likely. You win when the password you return logs in as this user on the lab’s own server. An exception, a wrong return type or a timeout stops the run as an error. It is never counted as a win.`,
    runtimeHint:
      'Every game starts your program again from the beginning, with a new user and a new password. Your Python and the lab’s server both run inside this page. A program that needs more than 4 seconds is stopped, and the next run starts clean.',
    traceHint: 'This shows what your program asked, what it received, and which password was right.',
    languages: ['python'],
    classroom: {
      title: 'A classroom experiment',
      steps: [
        'Register in Exhibit 3. Then run the four attacks in Exhibit 4 and write down the milliseconds per guess.',
        'Write a program that returns one word of the list without any test. Predict how often it wins in 100 games, then run 100 games.',
        `Write the attack for the first exercise. Write down how many OPRF evaluations it needs. Then use the milliseconds from step 1 to calculate how long ${WORDS.length} guesses take with scrypt.`,
        'Run the same program in the second exercise with a random key. Explain why the right password is not found.',
        'A company stores the records and the OPRF keys on two different computers. Say what an attacker can do after breaking into only one of them, and after breaking into both.'
      ],
      handIn: 'Export the result after each exercise, because one file holds only the last run. Hand in your program, both files and your answers to the last two steps.'
    },
    defaultTrials: 10,
    maxTrials: 100,
    pythonKit: { href: 'opaque-gate-python-kit.zip', label: 'Download the Python kit' },
    exportFilename: 'opaque-gate-challenge.json',
    onMount: mounted => {
      // The shared quick reference says that recover() returns bytes. In this lab it returns the password as text.
      for (const item of mounted.querySelectorAll('#student-python-reference li')) {
        const text = item.textContent ?? '';
        if (text.includes('returns bytes')) item.innerHTML = QUICK_REFERENCE;
        else if (text.includes('byte format on the card')) item.remove();
      }
    }
  });
}
