"""The distance-bounding game: an attacker asks a distant card in advance.

Your job is to predict how often the verifier accepts this attacker.

This file is a separate Python version of the game on the page. Every session really runs: the
card and the verifier derive the two registers from the key and a fresh nonce, the attacker asks
the card with guessed challenges, and the verifier counts the wrong answers.
"""

import hashlib
import hmac
import math
import secrets

from labkit.scenario import Game, Outcome, Round, Rules

EXERCISES = ("pre-ask-success",)
ATTACKS = 5
SESSIONS = 1_000  # each attack is tried in this many sessions, every one with a new nonce
WIDTH = 5         # the interval reaches about this many standard deviations to both sides
CLEAR = 0.18      # in one attack of each game, every careless rule is at least this far off
ROUNDS = range(5, 17)
SHAPE = "the acceptance rate as a number from 0 to 1, for example 0.25."


# ---------- The rules ----------

def interval(rate):
    """The Wilson interval around a measured rate. It is wide enough to practically never miss."""
    spread = WIDTH * WIDTH / SESSIONS
    middle = (rate + spread / 2) / (1 + spread)
    reach = math.sqrt(rate * (1 - rate) * spread + spread * spread / 4) / (1 + spread)
    return max(0.0, middle - reach), min(1.0, middle + reach)


def read(item, place):
    if isinstance(item, bool) or not isinstance(item, (int, float)):
        raise TypeError(f"Item {place} of your list is not a number. Return {SHAPE}")
    return float(item)


def agrees(prediction, measured):
    low, high = interval(measured)
    return low <= prediction <= high


RULES = Rules("attack", f"each is {SHAPE}", read, agrees, lambda prediction: f"an acceptance rate of {prediction:.4f}")


# ---------- Drawing the attacks ----------

def at_most(allowed, coins, wrong):
    """The chance of at most `allowed` wrong answers when each of `coins` answers is wrong with this chance."""
    return sum(math.comb(coins, errors) * wrong**errors * (1 - wrong) ** (coins - errors)
               for errors in range(min(allowed, coins) + 1))


def true_rate(rounds, pre_asked, tolerated):
    """The exact chance of being accepted. It is used only to choose the attacks, never to judge."""
    # Give each part its own number of errors, and add all the cases that fit the allowance.
    return sum(math.comb(pre_asked, early) * 0.25**early * 0.75 ** (pre_asked - early)
               * at_most(tolerated - early, rounds - pre_asked, 0.5)
               for early in range(min(tolerated, pre_asked) + 1))


def careless_rates(rounds, pre_asked, tolerated):
    """What a hurried student may write instead."""
    late = rounds - pre_asked
    return {
        "three quarters in every round": at_most(tolerated, rounds, 0.25),
        "one half in every round": at_most(tolerated, rounds, 0.5),
        "a round that was asked in advance is always right": at_most(tolerated, late, 0.5),
        "no error is allowed": 0.75**pre_asked * 0.5**late,
        "exactly the tolerated number of errors": true_rate(rounds, pre_asked, tolerated)
        - (true_rate(rounds, pre_asked, tolerated - 1) if tolerated else 0),
        "each part gets the whole allowance": at_most(tolerated, pre_asked, 0.25) * at_most(tolerated, late, 0.5),
    }


def list_attacks():
    """All attacks with a rate from 0.1 to 0.9, and those where every careless rule is far off."""
    fair, telling = [], []
    for rounds in ROUNDS:
        for pre_asked in range(rounds + 1):
            for tolerated in range(rounds):
                attack = rounds, pre_asked, tolerated
                rate = true_rate(*attack)
                if 0.1 <= rate <= 0.9:
                    fair.append(attack)
                    if all(abs(careless - rate) >= CLEAR for careless in careless_rates(*attack).values()):
                        telling.append(attack)
    return fair, telling


FAIR, TELLING = list_attacks()


def draw_attacks():
    """Draw different attacks. One of them, at a random place, is a telling one."""
    chosen = [secrets.choice(TELLING)]
    while len(chosen) < ATTACKS:
        attack = secrets.choice(FAIR)
        if attack not in chosen:
            chosen.insert(secrets.randbelow(len(chosen) + 1), attack)
    return [dict(zip(("rounds", "pre_asked", "tolerated_errors"), attack)) for attack in chosen]


# ---------- Running the sessions ----------

def pick_bits(choice, zero, one):
    """For each round: the bit from `one` where the choice is 1, and the bit from `zero` where it is 0."""
    return (choice & one) | (~choice & zero)


def registers(key, nonce, rounds):
    """The two registers that the card and the verifier share. One bit of a number is one round."""
    stream = int.from_bytes(hmac.digest(key, b"registers" + nonce, hashlib.sha256), "big")
    return stream >> rounds & (1 << rounds) - 1, stream & (1 << rounds) - 1


def session_is_accepted(key, rounds, pre_asked, tolerated):
    """Run one session with the attacker in place of the card, and apply the verifier's rule."""
    zero, one = registers(key, secrets.token_bytes(8), rounds)
    # Before the timed rounds, the attacker sends guessed challenges to the card. The card answers
    # each round only once. The attacker gets these answers and learns nothing else.
    asked = (1 << pre_asked) - 1
    guesses = secrets.randbits(rounds)
    stored = pick_bits(guesses, zero, one) & asked
    # Now the real challenges come. A stored answer is useful only where the guess was right.
    challenges = secrets.randbits(rounds)
    useful = asked & ~(guesses ^ challenges)
    answers = pick_bits(useful, secrets.randbits(rounds), stored)
    wrong = answers ^ pick_bits(challenges, zero, one)
    return wrong.bit_count() <= tolerated


def replay(attacks):
    """Try every attack in many sessions and count how often the verifier accepts."""
    outcomes, key = [], secrets.token_bytes(16)
    for attack in attacks:
        setting = attack["rounds"], attack["pre_asked"], attack["tolerated_errors"]
        accepted = sum(session_is_accepted(key, *setting) for _ in range(SESSIONS))
        rate = accepted / SESSIONS
        low, high = interval(rate)
        outcomes.append(Outcome(rate, f"The verifier accepted {accepted} of {SESSIONS} sessions. The interval around "
                                      f"this rate goes from {low:.4f} to {high:.4f}."))
    return outcomes


def create_game(exercise, attacks=None):
    if exercise not in EXERCISES:
        raise ValueError(f"choose one of: {', '.join(EXERCISES)}")
    attacks = attacks or draw_attacks()
    names = [f"attack {number}" for number in range(1, len(attacks) + 1)]
    return Game(RULES, Round({"sessions": SESSIONS, "attacks": attacks}, names, lambda: replay(attacks)))
