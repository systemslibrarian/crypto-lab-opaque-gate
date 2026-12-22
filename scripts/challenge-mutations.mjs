/**
 * One deliberate mistake per entry, in the code that decides who wins the Challenge.
 * check-challenge-mutations.mjs applies them one at a time and requires the named test to fail.
 */
export const sourceFile = 'src/challenge/offline-guessing.ts';
export const testFile = 'tests/offline-guessing.test.ts';

const contract = 'pins the word list, the limits and the values that a program receives';
const outputs = 'gives the OPRF outputs of RFC 9497 and of the outside tools';
const attack = 'is won by the attack with the stolen key in fresh games, and never with another key';
const fresh = 'makes a new user, password, OPRF key, server key and envelope nonce for every game';
const chance = 'gives every word of the list the same chance';
const login = 'counts a password as right only when it completes a login as this user';
const words = 'says in plain words what happened';
const answers = 'decides unusual answers as the table of rules says';
const calls = 'decides unusual calls as the table of rules says, and a broken rule ends the game';
const names = 'names the mistake in a wrong call';
const limits = 'allows 8 calls to info() and 100 words in one game';
const record = 'records the verdict, the password and the number of OPRF evaluations';

const stolen = "exercise === 'with-oprf-key' ? record.oprfKey : null";
const textRule = "typeof value !== 'string' || value.length < 1 || value.length > PASSWORD_LIMIT";

export const mutations = [
  // The win condition: one complete login with the returned password.
  { name: 'a login that the client stops counts as a login', owner: login,
    before: 'and it stops the login.\n    return false;', after: 'and it stops the login.\n    return true;' },
  { name: 'no password logs in', owner: login,
    before: 'return ctEqual(await serverFinalize(ke3, serverState), sessionKey);',
    after: 'return !ctEqual(await serverFinalize(ke3, serverState), sessionKey);' },
  { name: 'the login ignores the password', owner: login,
    before: 'clientLoginStep1(password, account.username,', after: 'clientLoginStep1(account.password, account.username,' },
  { name: 'the login ignores the user name', owner: login,
    before: 'clientLoginStep1(password, account.username,', after: "clientLoginStep1(password, 'patron-a1b2c3'," },
  { name: 'the login uses the public key of the user as the server key', owner: login,
    before: 'account.record, account.serverPrivateKey, account.serverPublicKey',
    after: 'account.record, account.serverPrivateKey, account.record.clientPublicKey' },
  { name: 'the login uses the slow stretching of the exhibits', owner: login,
    before: 'clientLoginStep1(password, account.username, { stretchFn: GAME_STRETCH })',
    after: 'clientLoginStep1(password, account.username)' },
  { name: 'every word of the list wins', owner: answers,
    before: 'won: await passwordLogsIn(answer, account),', after: 'won: WORDS.includes(answer),' },
  { name: 'the result is not passed on', owner: attack,
    before: 'won: result.won,', after: 'won: true,' },

  // The registration.
  { name: 'the OPRF output is changed before it is used', owner: contract,
    before: 'const GAME_STRETCH = stretchIdentity;',
    after: 'const GAME_STRETCH: typeof stretchIdentity = output => output.slice().reverse();' },
  { name: 'the user is registered with another password', owner: contract,
    before: 'register(plan.password,', after: 'register(WORDS[0]!,' },
  { name: 'the user is registered with another name', owner: contract,
    before: 'register(plan.password, plan.username,', after: "register(plan.password, 'patron'," },
  { name: 'the fixed envelope nonce of a test is ignored', owner: contract,
    before: '    envelopeNonce: plan.envelopeNonce\n', after: '    envelopeNonce: undefined\n' },

  { name: 'the user is registered with another OPRF key', owner: contract,
    before: 'plan.oprfKey, plan.serverPublicKey, {', after: 'plan.serverPrivateKey, plan.serverPublicKey, {' },
  { name: 'the user is registered with another server key', owner: contract,
    before: 'plan.oprfKey, plan.serverPublicKey, {', after: 'plan.oprfKey, generateKeyPair().publicKey, {' },
  { name: 'the registration uses the slow stretching of the exhibits', owner: contract,
    before: '    stretchFn: GAME_STRETCH,\n', after: '' },

  // New random values in every game.
  { name: 'every game has the same user name', owner: fresh,
    before: "username: `patron-${tail.join('')}`,", after: "username: 'patron-000000'," },
  { name: 'every user has the first word', owner: fresh,
    before: 'WORDS[randomIndex(WORDS.length)]!', after: 'WORDS[0]!' },
  { name: 'the last word is never used', owner: chance,
    before: 'WORDS[randomIndex(WORDS.length)]!', after: 'WORDS[randomIndex(WORDS.length - 1)]!' },
  { name: 'some words are more likely than others', owner: chance,
    before: 'const usable = 256 - (256 % size);', after: 'const usable = 256;' },
  { name: 'every game has the same OPRF key', owner: fresh,
    before: 'oprfKey: generateOprfKey().oprfPrivate,', after: 'oprfKey: new Uint8Array(32).fill(generateOprfKey ? 7 : 7),' },
  { name: 'every game has the same server key', owner: fresh,
    before: 'const server = generateKeyPair();',
    after: 'const box = globalThis as { server?: ReturnType<typeof generateKeyPair> };\n  const server = (box.server ??= generateKeyPair());' },
  { name: 'every game has the same envelope nonce', owner: fresh,
    before: '    envelopeNonce: plan.envelopeNonce\n', after: '    envelopeNonce: plan.envelopeNonce ?? new Uint8Array(32)\n' },

  // What the program is told.
  { name: 'info() gives the password away', owner: contract,
    before: '    words: WORDS,\n', after: '    words: WORDS,\n    password: account.password,\n' },
  { name: 'one word is missing from info()', owner: contract,
    before: '    words: WORDS,\n', after: '    words: WORDS.slice(1),\n' },
  { name: 'info() gives the OPRF key away in the second exercise', owner: contract,
    before: stolen, after: 'record.oprfKey' },
  { name: 'info() hides the OPRF key in the first exercise', owner: contract,
    before: stolen, after: 'null' },
  { name: 'info() gives the private key of the server away', owner: contract,
    before: 'server_public_key: account.serverPublicKey,', after: 'server_public_key: account.serverPrivateKey,' },
  { name: 'the record has no user name', owner: contract,
    before: 'credential_identifier: record.credentialIdentifier,', after: "credential_identifier: '',"},
  { name: 'the record has the wrong public key', owner: contract,
    before: 'client_public_key: record.clientPublicKey,', after: 'client_public_key: account.serverPublicKey,' },
  { name: 'the record has the wrong masking key', owner: contract,
    before: 'masking_key: record.maskingKey,', after: 'masking_key: record.envelope.slice(0, 32),' },
  { name: 'the record has only the nonce of the envelope', owner: contract,
    before: 'envelope: record.envelope,', after: 'envelope: record.envelope.slice(0, 32),' },
  { name: 'oprf() always uses the key of the user', owner: attack,
    before: 'words.map(word => oprfOutput(key, word))', after: 'words.map(word => oprfOutput(key && account.oprfKey, word))' },
  { name: 'oprf() evaluates the words in capitals', owner: outputs,
    before: 'encode(word)', after: 'encode(word.toUpperCase())' },
  { name: 'oprf() gives the outputs in the wrong order', owner: outputs,
    before: 'words.map(word => oprfOutput(key, word))', after: 'words.map(word => oprfOutput(key, word)).reverse()' },

  // The limits.
  { name: 'larger batches than the page says', owner: contract,
    before: 'export const BATCH_LIMIT = 50;', after: 'export const BATCH_LIMIT = 100;' },
  { name: 'more evaluations than the page says', owner: contract,
    before: 'export const EVALUATION_LIMIT = 100;', after: 'export const EVALUATION_LIMIT = 200;' },
  { name: 'more calls to info() than the page says', owner: contract,
    before: 'export const INFO_LIMIT = 8;', after: 'export const INFO_LIMIT = 9;' },
  { name: 'longer passwords than the rules say', owner: contract,
    before: 'export const PASSWORD_LIMIT = 64;', after: 'export const PASSWORD_LIMIT = 65;' },
  { name: 'the evaluation limit is not used', owner: limits,
    before: 'budget: EVALUATION_LIMIT,', after: 'budget: 1_000,' },
  { name: 'the limit for info() is not used', owner: limits,
    before: 'publicLimit: INFO_LIMIT,', after: 'publicLimit: 1_000,' },
  { name: 'evaluations are free', owner: limits,
    before: 'counted: true,', after: 'counted: false,' },
  { name: 'a call costs one, however many words it has', owner: limits,
    before: 'cost: argument => readOprfCall(argument).words.length,', after: 'cost: argument => (readOprfCall(argument), 1),' },
  { name: 'info() uses up evaluations', owner: limits,
    before: 'counted: false,', after: 'counted: true,' },

  // Wrong calls and wrong answers stop the game.
  { name: 'info() takes an argument', owner: calls,
    before: 'if (!empty) throw', after: 'if (false) throw' },
  { name: 'info(None) stops the game', owner: calls,
    before: 'argument === null || ', after: '' },
  { name: 'oprf() takes any number of arguments', owner: calls,
    before: ' || argument.length !== 2', after: '' },
  { name: 'one word in place of a list gets the wrong explanation', owner: names,
    before: ' || !Array.isArray(argument[1])', after: '' },
  { name: 'an empty list of words is allowed', owner: calls,
    before: 'list.length < 1 || list.length > BATCH_LIMIT', after: 'list.length > BATCH_LIMIT' },
  { name: 'a list of any length is allowed', owner: names,
    before: 'list.length < 1 || list.length > BATCH_LIMIT', after: 'list.length < 1' },
  { name: 'the words are not checked', owner: calls,
    before: "list.map(word => readText(word, 'Each word'))", after: 'list as string[]' },
  { name: 'a missing key gets the wrong explanation', owner: names,
    before: 'if (key === null) {', after: 'if (false) {' },
  { name: 'a key of the wrong length gets the wrong explanation', owner: names,
    before: ' || key.length !== Nsk', after: '' },
  { name: 'a key outside the range gets the wrong explanation', owner: names,
    before: "    assertP256SecretKey('The key', key);\n", after: '    void assertP256SecretKey;\n' },
  { name: 'a list of numbers in place of the key gets the wrong explanation', owner: names,
    before: '!(key instanceof Uint8Array) || ', after: '' },
  { name: 'bytes get no explanation', owner: answers,
    before: 'if (raw instanceof Uint8Array) {', after: 'if (false) {' },
  { name: 'an answer of any type is allowed', owner: answers,
    before: textRule, after: '(value as string).length < 1 || (value as string).length > PASSWORD_LIMIT' },
  { name: 'an empty answer is allowed', owner: answers,
    before: textRule, after: "typeof value !== 'string' || value.length > PASSWORD_LIMIT" },
  { name: 'an answer of any length is allowed', owner: answers,
    before: textRule, after: "typeof value !== 'string' || value.length < 1" },

  // The explanation and the record after the game.
  { name: 'a lucky guess looks like a recovered password', owner: words,
    before: "return exercise === 'with-oprf-key'\n", after: 'return exercise\n' },
  { name: 'a text that is not on the list gets no explanation', owner: words,
    before: 'if (!WORDS.includes(result.answer)) {', after: 'if (false) {' },
  { name: 'a wrong word shows the returned word as the password', owner: words,
    before: 'does not log in as ${username}. The password was “${password}”.',
    after: 'does not log in as ${username}. The password was “${result.answer}”.' },
  { name: 'a text that is not on the list hides the password', owner: words,
    before: 'The password of ${username} was “${password}”.', after: 'The password of ${username} was “…”.' },
  { name: 'the number of evaluations is wrong in the explanation', owner: words,
    before: 'in this game: ${result.evaluations}.', after: 'in this game: ${WORDS.length}.' },
  { name: 'calls are counted in place of words', owner: record,
    before: 'calls.reduce((sum, entry) => sum + (entry.output as readonly WireValue[]).length, 0)', after: 'calls.length' },
  { name: 'calls of info() are counted as evaluations', owner: record,
    before: "const calls = log.filter(entry => entry.method === 'oprf');",
    after: 'const calls = log.map(entry => (Array.isArray(entry.output) ? entry : { output: [null] }));' },
  { name: 'the record shows the wrong exercise', owner: record,
    before: '          exercise,\n', after: "          exercise: 'with-oprf-key',\n" },
  { name: 'the record shows the user name of another game', owner: record,
    before: '          username: account.username,', after: '          username: randomPlan().username,' },
  { name: 'the record shows the answer as the password', owner: record,
    before: '          password: account.password,', after: '          password: result.answer.toUpperCase(),' },
  { name: 'the record shows the password as the answer', owner: record,
    before: 'returned_password: answer,', after: 'returned_password: account.password,' },
  { name: 'the record says that every answer logs in', owner: record,
    before: 'logs_in: result.won,', after: 'logs_in: true,' },
  { name: 'the record says that the key was always stolen', owner: record,
    before: "oprf_key_stolen: exercise === 'with-oprf-key',", after: 'oprf_key_stolen: true,' },
  { name: 'the record has the wrong number of evaluations', owner: record,
    before: 'oprf_evaluations: result.evaluations', after: 'oprf_evaluations: log.length' }
];
