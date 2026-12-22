"""The offline guessing game: a stolen OPAQUE registration record and a list of 50 words.

Every game registers a new invented user. The password is one of the words in wordlist.txt. Your job
is to find it. In the first exercise the user's OPRF key was stolen together with the record. In the
second exercise it was not.

This file is a separate Python version of the game on the page. It uses only the Python standard
library and the small functions in labkit/.
"""

import secrets
from collections import namedtuple
from pathlib import Path

from labkit import opaque, p256_oprf

EXERCISES = ("with-oprf-key", "without-oprf-key")
WORDS = tuple(Path(__file__).with_name("wordlist.txt").read_text(encoding="utf-8").split())

BATCH_LIMIT = 50
EVALUATION_LIMIT = 100
INFO_LIMIT = 8
PASSWORD_LIMIT = 64

Account = namedtuple("Account", "username password oprf_key server_public_key record")
Result = namedtuple("Result", "won title detail")


def new_key():
    """A random private key for P-256."""
    return (1 + secrets.randbelow(p256_oprf.N - 1)).to_bytes(32, "big")


def new_account():
    """Register a new user with a random name, password, OPRF key, server key and envelope nonce."""
    username, password = f"patron-{secrets.token_hex(3)}", secrets.choice(WORDS)
    oprf_key, server_public_key = new_key(), p256_oprf.public_key(new_key())
    record = opaque.make_record(password.encode(), oprf_key, server_public_key, secrets.token_bytes(32), username.encode())
    return Account(username, password, oprf_key, server_public_key, record)


def password_logs_in(password, account):
    """The win condition: this password logs in as the user.

    The page runs one complete login. This kit makes the record from the password again, with the
    same envelope nonce. The login works exactly when both records are equal, because the client
    then has the keys that belong to the stored record.
    """
    nonce = account.record["envelope"][:32]
    again = opaque.make_record(password.encode("utf-8"), account.oprf_key, account.server_public_key, nonce, account.username.encode())
    return again == account.record


def judge(answer, exercise, account, evaluations=0):
    """Check one answer and say in plain words what happened."""
    name, password = account.username, account.password
    count = f"OPRF evaluations in this game: {evaluations}."
    if password_logs_in(answer, account):
        if exercise == "with-oprf-key":
            return Result(True, "Password recovered", f'"{answer}" logs in as {name}. {count}')
        return Result(
            True, "The guess was right",
            f'"{answer}" logs in as {name}. Without the OPRF key your program could not test it first, so this was luck. '
            f"A guess is right in about 1 of {len(WORDS)} games. {count}",
        )
    if answer not in WORDS:
        return Result(
            False, "This text is not on the word list",
            f'You returned "{answer}". Every password in this game is on the list. The password of {name} was "{password}". {count}',
        )
    return Result(False, "Wrong password", f'"{answer}" does not log in as {name}. The password was "{password}". {count}')


def _receive(value):
    """Turn a value from your program into the form in which the page receives it.

    Tuples become lists, and every kind of bytes becomes bytes. Half of a two-part character, which
    is not valid text, becomes the replacement character.
    """
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value)
    if isinstance(value, (list, tuple)):
        return [_receive(item) for item in value]
    if isinstance(value, str):
        return value.encode("utf-16-le", "surrogatepass").decode("utf-16-le", "replace")
    return value


def _receive_call(arguments):
    """As on the page, one argument arrives as itself, and several arrive as a list."""
    return _receive(arguments[0] if len(arguments) == 1 else arguments)


def _check_text(value, name):
    # The page counts characters as JavaScript does: most count as one, an emoji as two or more.
    if not isinstance(value, str) or not 1 <= len(value.encode("utf-16-le")) // 2 <= PASSWORD_LIMIT:
        raise TypeError(f"{name} must be text with 1 to {PASSWORD_LIMIT} characters.")


class Game:
    """One fresh game. Your program receives its methods as `oracle`, all except finish()."""

    def __init__(self, exercise, account=None):
        if exercise not in EXERCISES:
            raise ValueError(f"choose one of: {', '.join(EXERCISES)}")
        self._exercise = exercise
        self._account = account or new_account()
        self._info_calls = self._evaluations = 0

    def info(self, *arguments):
        """info(): the 50 words, the server's public key and the stolen record."""
        self._info_calls += 1
        if self._info_calls > INFO_LIMIT:
            raise RuntimeError(f"This game allows at most {INFO_LIMIT} calls to info().")
        if _receive_call(arguments) not in (None, []):
            raise TypeError("Call oracle.info() with nothing between the parentheses.")
        stolen = self._account.oprf_key if self._exercise == "with-oprf-key" else None
        return {
            "words": list(WORDS),
            "server_public_key": self._account.server_public_key,
            "record": {"credential_identifier": self._account.username, **self._account.record, "oprf_key": stolen},
        }

    def oprf(self, *arguments):
        """oprf(key, words): one 32-byte OPRF output for each word, made with this key."""
        received = _receive_call(arguments)
        if not isinstance(received, list) or len(received) != 2 or not isinstance(received[1], list):
            raise TypeError("oracle.oprf needs a key and then a list of words: oracle.oprf(key, words).")
        key, words = received
        if not 1 <= len(words) <= BATCH_LIMIT:
            raise ValueError(f"oracle.oprf takes 1 to {BATCH_LIMIT} words in one call, and you sent {len(words)}.")
        for word in words:
            _check_text(word, "Each word")
        if key is None:
            raise ValueError('The key is None. When the OPRF key was not stolen, info["record"]["oprf_key"] is None, and there is no key to use.')
        if not isinstance(key, bytes) or len(key) != 32:
            raise ValueError("The key must be 32 bytes.")
        if not p256_oprf.is_key(key):
            raise ValueError(
                "The key is not a valid P-256 key. As a number it must be at least 1 and smaller than the order of the curve. "
                "For a random key, use secrets.token_bytes(32)."
            )
        self._evaluations += len(words)
        if self._evaluations > EVALUATION_LIMIT:
            raise RuntimeError(
                f"Over budget: this game allows {EVALUATION_LIMIT} words in total, "
                f"and this call to oracle.oprf brings your total to {self._evaluations}."
            )
        return [p256_oprf.evaluate(key, word.encode("utf-8")) for word in words]

    def finish(self, answer):
        """Check the answer of your program. run_game.py calls this after your program has ended."""
        answer = _receive(answer)
        if isinstance(answer, bytes):
            raise TypeError("recover(oracle) must return the password as text (str), but it returned bytes. Add .decode() to turn bytes into text.")
        _check_text(answer, "The password that recover(oracle) returns")
        return judge(answer, self._exercise, self._account, self._evaluations)


def create_game(exercise):
    return Game(exercise)
