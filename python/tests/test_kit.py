"""Checks for the take-home kit. Run from this folder's parent: python3 -m unittest discover -s tests"""

import contextlib
import io
import json
import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.dont_write_bytecode = True

import oracle  # noqa: E402
import run_game  # noqa: E402
from labkit import opaque, p256_oprf  # noqa: E402

unhex = bytes.fromhex
FIXTURE = json.loads(
    (ROOT / "fixtures" / "offline-guessing.json").read_text(encoding="utf-8"),
    object_hook=lambda row: unhex(row["__bytes__"]) if set(row) == {"__bytes__"} else row,
)
SAMPLE = FIXTURE["game"]
KEY, PASSWORD, NAME = unhex(SAMPLE["oprf_key"]), SAMPLE["password"], SAMPLE["username"]
RECORD = {name: unhex(SAMPLE[name]) for name in ("client_public_key", "masking_key", "envelope")}
ACCOUNT = oracle.Account(NAME, PASSWORD, KEY, unhex(SAMPLE["server_public_key"]), RECORD)
WITH, WITHOUT = oracle.EXERCISES
FILES = {WITH: "with_oprf_key.py", WITHOUT: "without_oprf_key.py"}


def program(folder, name, old="", new=""):
    """Load a program of the kit. With `old` and `new`, change it first, as a control does."""
    path = ROOT / folder / name
    if not old:
        return run_game.load_program(path)
    source = path.read_text(encoding="utf-8")
    assert source.count(old) == 1, old
    space = {}
    exec(source.replace(old, new), space)
    return lambda: space["recover"]


def play(start, exercise):
    """Play one game without showing what the program prints."""
    with contextlib.redirect_stdout(io.StringIO()):
        return run_game.play(start(), exercise)


class OpaqueTests(unittest.TestCase):
    def test_the_oprf_outputs_of_rfc_9497_and_of_the_outside_tools_are_reproduced(self):
        published = FIXTURE["rfc9497"]
        for row in published["vectors"]:
            self.assertEqual(p256_oprf.evaluate(unhex(published["key"]), unhex(row["input"])).hex(), row["output"])
        for word, output in SAMPLE["oprf_outputs"].items():
            self.assertEqual(p256_oprf.evaluate(KEY, word.encode()).hex(), output)
        self.assertEqual(p256_oprf.evaluate(unhex(SAMPLE["other_key"]), PASSWORD.encode()).hex(), SAMPLE["other_key_output"])

    def test_the_records_of_rfc_9807_are_reproduced(self):
        for row in FIXTURE["rfc9807"]:
            with self.subTest(row["section"]):
                key, password = unhex(row["oprf_key"]), row["password"].encode()
                output = p256_oprf.evaluate(key, password)
                self.assertEqual(output.hex(), row["oprf_output"])
                self.assertEqual(opaque.randomized_password(output).hex(), row["randomized_password"])
                record = opaque.make_record(
                    password, key, unhex(row["server_public_key"]), unhex(row["envelope_nonce"]),
                    client_identity=row["client_identity"].encode(), server_identity=row["server_identity"].encode())
                self.assertEqual({name: value.hex() for name, value in record.items()}, {name: row[name] for name in record})

    def test_the_example_record_from_the_outside_tools_is_reproduced(self):
        self.assertEqual(p256_oprf.public_key(unhex(SAMPLE["server_private_key"])), ACCOUNT.server_public_key)
        record = opaque.make_record(PASSWORD.encode(), KEY, ACCOUNT.server_public_key, unhex(SAMPLE["envelope_nonce"]), NAME.encode())
        self.assertEqual(record, RECORD)

    def test_points_and_keys_at_the_edges(self):
        base = (*p256_oprf.G, 1)
        order, one = p256_oprf.N, p256_oprf._compress(base)
        self.assertEqual(p256_oprf._multiply(order, base)[2], 0)  # N times any point is the neutral point
        self.assertEqual(p256_oprf._compress(p256_oprf._multiply(order + 1, base)), one)
        minus = p256_oprf.public_key((order - 1).to_bytes(32, "big"))
        self.assertEqual((minus[0] + one[0], minus[1:]), (5, one[1:]))  # the same x, the other sign of y
        double = p256_oprf._double(base)
        self.assertEqual(p256_oprf._compress(p256_oprf._add(base, base)), p256_oprf._compress(double))
        for number, valid in ((0, False), (1, True), (order - 1, True), (order, False), (2**256 - 1, False)):
            self.assertEqual(p256_oprf.is_key(number.to_bytes(32, "big")), valid, number)


class GameTests(unittest.TestCase):
    def test_the_word_list_and_the_limits_are_those_of_the_page(self):
        self.assertEqual((len(oracle.WORDS), len(set(oracle.WORDS))), (50, 50))
        for word in oracle.WORDS:
            self.assertRegex(word, r"\A[a-z0-9]{9,12}\Z")
        limits = (oracle.BATCH_LIMIT, oracle.EVALUATION_LIMIT, oracle.INFO_LIMIT, oracle.PASSWORD_LIMIT)
        self.assertEqual(limits, (50, 100, 8, 64))

    def test_info_gives_the_stolen_values_only(self):
        for exercise, key in ((WITH, KEY), (WITHOUT, None)):
            self.assertEqual(oracle.Game(exercise, ACCOUNT).info(), {
                "words": list(oracle.WORDS),
                "server_public_key": ACCOUNT.server_public_key,
                "record": {"credential_identifier": NAME, **RECORD, "oprf_key": key},
            })

    def test_only_the_password_of_the_user_logs_in(self):
        for word in (PASSWORD, "library2026", "tenthpage10", "not found", PASSWORD.upper(), PASSWORD + " "):
            self.assertEqual(oracle.password_logs_in(word, ACCOUNT), word == PASSWORD, word)
        # Every part of the record counts: with one changed byte in it, the right password fails too.
        for name, value in RECORD.items():
            changed = {**RECORD, name: value[:-1] + bytes([value[-1] ^ 1])}
            self.assertFalse(oracle.password_logs_in(PASSWORD, ACCOUNT._replace(record=changed)), name)
        self.assertFalse(oracle.password_logs_in(PASSWORD, ACCOUNT._replace(username="patron-000000")))
        self.assertFalse(oracle.password_logs_in(PASSWORD, ACCOUNT._replace(oprf_key=unhex(SAMPLE["other_key"]))))

    def test_the_result_says_in_plain_words_what_happened(self):
        self.assertEqual(oracle.judge(PASSWORD, WITH, ACCOUNT, 50), (
            True, "Password recovered", '"shelfmark41" logs in as patron-a1b2c3. OPRF evaluations in this game: 50.'))
        self.assertEqual(oracle.judge(PASSWORD, WITHOUT, ACCOUNT), (
            True, "The guess was right",
            '"shelfmark41" logs in as patron-a1b2c3. Without the OPRF key your program could not test it first, so this was luck. '
            "A guess is right in about 1 of 50 games. OPRF evaluations in this game: 0."))
        for exercise in oracle.EXERCISES:
            self.assertEqual(oracle.judge("not found", exercise, ACCOUNT, 7), (
                False, "This text is not on the word list",
                'You returned "not found". Every password in this game is on the list. The password of patron-a1b2c3 was "shelfmark41". '
                "OPRF evaluations in this game: 7."))
            self.assertEqual(oracle.judge("library2026", exercise, ACCOUNT, 7), (
                False, "Wrong password",
                '"library2026" does not log in as patron-a1b2c3. The password was "shelfmark41". OPRF evaluations in this game: 7.'))

    def test_every_game_has_a_new_user_with_new_secrets(self):
        accounts = [oracle.new_account() for _ in range(300)]
        for name in ("oprf_key", "server_public_key"):
            self.assertEqual(len({getattr(account, name) for account in accounts}), 300, name)
        self.assertEqual(len({account.record["envelope"][:32] for account in accounts}), 300)
        self.assertGreater(len({account.username for account in accounts}), 290)
        # 300 draws leave out 8 or more of the 50 words with probability below 10**-13.
        self.assertGreater(len({account.password for account in accounts}), 42)
        for account in accounts[:20]:
            self.assertRegex(account.username, r"\Apatron-[0-9a-f]{6}\Z")
            self.assertIn(account.password, oracle.WORDS)
            self.assertTrue(oracle.password_logs_in(account.password, account))

    def test_the_limits_of_one_game(self):
        reading, asking = oracle.Game(WITH, ACCOUNT), oracle.Game(WITH, ACCOUNT)
        for _ in range(oracle.INFO_LIMIT):
            reading.info()
        with self.assertRaisesRegex(RuntimeError, "at most 8 calls"):
            reading.info()
        with mock.patch.object(p256_oprf, "evaluate", return_value=bytes(32)):
            asking.oprf(KEY, oracle.WORDS)
            asking.oprf(KEY, oracle.WORDS[:49])
            self.assertEqual(len(asking.oprf(KEY, ["one more"])), 1)
            with self.assertRaisesRegex(RuntimeError, "allows 100 words in total.* brings your total to 101"):
                asking.oprf(KEY, ["one too many"])

    def test_wrong_calls_name_the_mistake(self):
        for arguments, error, message in (
            ((KEY, PASSWORD), TypeError, "a key and then a list of words"),
            ((KEY, []), ValueError, "you sent 0"),
            ((KEY, [PASSWORD] * 51), ValueError, "you sent 51"),
            ((KEY, [""]), TypeError, "Each word must be text with 1 to 64 characters"),
            ((None, [PASSWORD]), ValueError, "The key is None. When the OPRF key was not stolen"),
            ((KEY[1:], [PASSWORD]), ValueError, "The key must be 32 bytes"),
            ((bytes(32), [PASSWORD]), ValueError, "The key is not a valid P-256 key. As a number it must be at least 1"),
            ((list(KEY), [PASSWORD]), ValueError, "The key must be 32 bytes"),
        ):
            with self.assertRaisesRegex(error, message):
                oracle.Game(WITHOUT, ACCOUNT).oprf(*arguments)
        with self.assertRaisesRegex(TypeError, "but it returned bytes"):
            oracle.Game(WITH, ACCOUNT).finish(PASSWORD.encode())
        with self.assertRaisesRegex(ValueError, "choose one of: with-oprf-key, without-oprf-key"):
            oracle.create_game("something-else")


class SameAsThePageTests(unittest.TestCase):
    """What your program can do is the same here and on the page."""

    def play(self, recover, exercise=WITH):
        with mock.patch.object(oracle, "new_account", return_value=ACCOUNT):
            return run_game.play(recover, exercise)

    def test_unusual_answers_are_decided_by_the_table_of_the_page(self):
        for row in FIXTURE["rules"]["answers"]:
            with self.subTest(row["case"]):
                if row["title"] is None:
                    with self.assertRaisesRegex(TypeError, r"recover\(oracle\) (returns )?must"):
                        self.play(lambda _, answer=row["answer"]: answer)
                else:
                    result = self.play(lambda _, answer=row["answer"]: answer)
                    self.assertEqual((result.title, result.won), (row["title"], row["title"] == "Password recovered"))

    def test_unusual_calls_are_decided_by_the_table_of_the_page(self):
        for row in FIXTURE["rules"]["calls"]:
            with self.subTest(row["method"], arguments=row["arguments"]):
                def recover(api, row=row):
                    getattr(api, row["method"])(*row["arguments"])
                    return PASSWORD

                if row["answered"]:
                    self.assertTrue(self.play(recover).won)
                else:
                    self.assertRaises((TypeError, ValueError), self.play, recover)
        # Python has more than one kind of bytes and of lists. The page receives them all as one.
        expected = [unhex(SAMPLE["oprf_outputs"][PASSWORD])]
        for key, words in ((bytearray(KEY), [PASSWORD]), (memoryview(KEY), (PASSWORD,))):
            self.assertEqual(oracle.Game(WITH, ACCOUNT).oprf(key, words), expected)
        # Half of a two-part character is not valid text. Both versions replace it.
        self.assertEqual(oracle.Game(WITH, ACCOUNT).oprf(KEY, ["\ud83d"]), [unhex(SAMPLE["oprf_outputs"]["\ufffd"])])

    def test_a_program_gets_the_two_calls_and_cannot_hide_a_broken_rule(self):
        def looks_inside(api):
            names = [name for name in ("info", "oprf", "finish", "_account") if hasattr(api, name)]
            self.assertEqual(names, ["info", "oprf"])
            api.info()["words"].clear()  # a copy, so the word list of the game stays complete
            self.assertEqual(len(api.info()["words"]), 50)
            return PASSWORD

        def hides_an_error(api):
            with contextlib.suppress(ValueError):
                api.oprf(None, [PASSWORD])
            return PASSWORD

        self.assertTrue(self.play(looks_inside).won)
        with self.assertRaisesRegex(ValueError, "The key is None"):
            self.play(hides_an_error)


class ProgramTests(unittest.TestCase):
    def test_the_attack_needs_the_key(self):
        for _ in range(3):
            self.assertEqual(play(program("solutions", FILES[WITH]), WITH).title, "Password recovered")
        # Control 1: the solution with a random key in place of the stolen one. Control 2: without the last guess.
        own_key = program("solutions", FILES[WITH], 'record["oprf_key"]', "__import__('secrets').token_bytes(32)")
        no_guess = program("solutions", FILES[WITHOUT], 'return secrets.choice(info["words"])', 'return "not found"')
        for start, exercise in ((own_key, WITH), (own_key, WITHOUT), (no_guess, WITHOUT)):
            result = play(start, exercise)
            self.assertEqual((result.won, result.title), (False, "This text is not on the word list"))
            self.assertIn("OPRF evaluations in this game: 50.", result.detail)

    def test_without_the_key_the_worked_program_only_guesses(self):
        with mock.patch.object(oracle, "new_account", return_value=ACCOUNT):
            with mock.patch("secrets.choice", return_value="library2026") as choice:
                self.assertEqual(play(program("solutions", FILES[WITHOUT]), WITHOUT).title, "Wrong password")
                choice.assert_called_once_with(list(oracle.WORDS))
            with mock.patch("secrets.choice", return_value=PASSWORD):
                self.assertEqual(play(program("solutions", FILES[WITHOUT]), WITHOUT).title, "The guess was right")

    def test_the_command_line_picks_the_exercise_and_counts(self):
        for folder, exercise, line in (
            ("solutions", WITH, "with-oprf-key: 1/1 wins"),
            ("starters", WITH, "with-oprf-key: 0/1 wins"),
            ("starters", WITHOUT, "without-oprf-key: 0/1 wins"),
        ):
            command = [sys.executable, "-B", str(ROOT / "run_game.py"), str(ROOT / folder / FILES[exercise]), "--trials", "1"]
            done = subprocess.run(command, capture_output=True, text=True, check=True)
            self.assertIn(line, done.stdout)


if __name__ == "__main__":
    unittest.main()
