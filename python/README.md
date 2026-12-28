# Distance Bounding Python kit

This kit plays the same game as the
[Challenge on the page](https://systemslibrarian.github.io/crypto-lab-distance-bounding/#challenge),
on your own computer. You need Python 3.10 or newer. There is nothing to install.

## Start here

1. Open `starters/pre_ask_success.py` and read it. It prints the five attacks of each game.
2. Run it. It says that the attacker is never accepted, so it wins no games yet.

   ```sh
   python3 run_game.py starters/pre_ask_success.py
   ```

3. Replace the TODO by your own formula.

On Windows, type `py` instead of `python3`.

## The exercise

A verifier sends one random challenge bit in each round and wants the right answer at once. An attacker
stands close to the verifier. The real card is far away, so there is no time to forward a challenge to
it. Instead, the attacker asks the card before the session, with guessed challenges. The card answers
every round only once. How often is the attacker accepted?

`scenario.info()` returns a dictionary:

| Name | Value |
| --- | --- |
| `sessions` | in how many sessions each attack is tried, always 1000 |
| `attacks` | a list of five attacks, each with `rounds`, `pre_asked` and `tolerated_errors` |

`rounds` is the number of rounds in a session. `pre_asked` is the number of rounds in which the attacker
asked the card in advance. `tolerated_errors` is the largest number of wrong answers with which the
verifier still accepts.

`predict(scenario)` must return a list of five acceptance rates from 0 to 1, in the order of the attacks.
Write 0.25 for 25 percent.

The game counts the accepted sessions and puts a Wilson interval around the measured rate, five standard
deviations wide on each side. A prediction is right when it is inside this interval. You win a game when
all five predictions are right.

A right formula practically never loses by bad luck. The interval reaches at most 0.08 to each side, and
it misses the true rate less than twice in a million attacks.

You may call `scenario.info()` up to 8 times per game. `run_game.py` prints what happened in each
game, then your success rate with a 95% interval. Add `--trials 20` to play more games.

As on the page, your program runs in its own Python process and gets only the methods of the scenario.
The measurement runs only after your answer is in. Your program may use 4 seconds for each game. An
error, a broken rule or more time than that ends the whole run, and the stopped game is not a win and
not a loss.

## One difference from the page

The page also gives every answer a travel time and checks it. The attacker stands close to the verifier
there and always answers in time, so the time never decides. This kit leaves the time out and counts
only the wrong answers. It also handles all the rounds of a session together, as the bits of one number.

## What is in the kit

- `starters/`: the program for you to finish.
- `solutions/`: a worked answer. Try it yourself first.
- `oracle.py`: the drawing of the game and the sessions.
- `run_game.py`: plays the games and counts the wins.
- `labkit/`: the frame of the game, the separate process and small helper functions. You do not need
  to read it.
- `tests/` and `fixtures/`: checks for the kit itself. Run them with
  `python3 -m unittest discover -s tests`.
