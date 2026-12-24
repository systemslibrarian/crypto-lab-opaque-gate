# OPAQUE Gate Python kit

This kit plays the same games as the
[Challenge on the page](https://systemslibrarian.github.io/crypto-lab-opaque-gate/#challenge),
on your own computer. You need Python 3.10 or newer. There is nothing to install.

## Start here

1. Open `starters/with_oprf_key.py` and read it. It already asks for the stolen record and prints it.
2. Run it. It returns a text that is nobody's password, so it wins no games yet.

   ```sh
   python3 run_game.py starters/with_oprf_key.py
   ```

3. Change the program until it wins. Then continue with `starters/without_oprf_key.py`.

On Windows, type `py` instead of `python3`.

## The two exercises

| File | Your program receives | It must return |
| --- | --- | --- |
| `with_oprf_key.py` | one user's stolen record, with the user's OPRF key in it | the password of that user |
| `without_oprf_key.py` | the same kind of record, but the OPRF key was not stolen | the password of that user |

Every game registers a new invented user. The password is one of the 50 words in `wordlist.txt`.
Return the password as text (`str`, not bytes). You win when this password logs in as the user. One
guess from the list is right in 1 game out of 50 on average, which is 2%.

You cannot do better than that 2% in the second exercise. The task there is to find out why.

## The oracle

| Call | What it does |
| --- | --- |
| `oracle.info()` | returns a dictionary with `"words"`, `"server_public_key"` and `"record"`. |
| `oracle.oprf(key, words)` | takes a 32-byte key and a list of words. Returns a list with one 32-byte OPRF output for each word. |

`oracle.oprf` only does the P-256 arithmetic, which Python does not have. It is not the server, and it does
not know the user's key. You can give it a key of your own, for example `secrets.token_bytes(32)`.

The record is a dictionary with five entries:

| Entry | What it is |
| --- | --- |
| `"credential_identifier"` | the user name, as text |
| `"client_public_key"` | the user's public key, 33 bytes |
| `"masking_key"` | `hkdf_expand(randomized_password, b"MaskingKey")`, 32 bytes |
| `"envelope"` | a nonce of 32 bytes, then a tag of 32 bytes. The key of the tag is `hkdf_expand(randomized_password, nonce + b"AuthKey")`. |
| `"oprf_key"` | the user's OPRF key, 32 bytes, or `None` when it was not stolen |

`randomized_password` is `hkdf_extract(b"", output + output)`, where `output` is the OPRF output for the
password. With key stretching, the second half would be the stretched output. This game has no
stretching. Both `hkdf` functions are in the starters.

One call of `oracle.oprf` takes up to 50 words, and all calls of one game together up to 100 words. You
may call `oracle.info()` 8 times. A call that breaks a rule ends the game as an error, as on the page,
even when your program catches the error.

`run_game.py` prints what happened in each game, then your success rate with a 95% interval.
Add `--trials 100` to play more games.

As on the page, your program runs in its own Python process and gets only the methods of the oracle.
The secret values stay in the other process. Your program may use 4 seconds for each game. An error, a
broken rule or more time than that ends the whole run, and the stopped game is not a win and not a loss.

## What is in the kit

- `starters/`: programs for you to finish.
- `solutions/`: one worked answer for each exercise. Try it yourself first.
- `wordlist.txt`: the 50 invented passwords.
- `oracle.py`: the registration, the stolen record and the rules of the game.
- `run_game.py`: plays the games and counts the wins.
- `labkit/separate_process.py`: runs your program in its own process.
- `labkit/`: the OPRF, the record of OPAQUE and small helper functions. You do not need to read it.
- `tests/` and `fixtures/`: checks for the kit itself. Run them with
  `python3 -m unittest discover -s tests`.

The code in `labkit/` is for this game only. It is slow, and it is not safe for real passwords. The
kit never uses a network.
