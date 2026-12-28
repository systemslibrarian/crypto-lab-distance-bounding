"""Checks for the take-home kit. Run from the kit's folder: python3 -m unittest discover -s tests"""

import json
import math
import unittest

from kit_checks import ROOT, FrameChecks, oracle, run_game

GAMES = json.loads((ROOT / "fixtures" / "pre_ask_success.json").read_text(encoding="utf-8"))["games"]
FACTS = ("rounds", "pre_asked", "tolerated_errors")


def chance_of_agreement(prediction, rate):
    """The exact chance that this prediction is in the interval when the true rate is `rate`."""
    total = oracle.SESSIONS
    if not 0 < prediction < 1:
        return 0
    fitting = [count for count in range(total + 1) if oracle.agrees(prediction, count / total)]
    return math.fsum(math.exp(math.lgamma(total + 1) - math.lgamma(count + 1) - math.lgamma(total - count + 1)
                              + count * math.log(rate) + (total - count) * math.log(1 - rate)) for count in fitting)


class DistanceBoundingTests(FrameChecks, unittest.TestCase):
    EXERCISE = "pre-ask-success"
    SOLUTION = STARTER = "pre_ask_success.py"
    # This program forgets that the attacker asked the card in only some of the rounds.
    CONTROL = ("1 / 4 if number < pre_asked else 1 / 2", "1 / 4")
    WRONG_ITEMS = ("0.25", None, True, [0.25], {"rate": 0.25})

    def wrong(self, answer):
        return answer - 0.5 if answer > 0.5 else answer + 0.5

    def test_games_worked_out_by_hand_are_reproduced(self):
        for attacks in GAMES:
            dealt = [{fact: one[fact] for fact in FACTS} for one in attacks]
            predicted = self.program()(run_game.open_oracle(oracle.create_game(self.EXERCISE, dealt))[0])
            for one, prediction, outcome in zip(attacks, predicted, oracle.replay(dealt), strict=True):
                with self.subTest(one["why"]):
                    self.assertAlmostEqual(prediction, one["rate"], 12)
                    self.assertAlmostEqual(oracle.true_rate(*(one[fact] for fact in FACTS)), one["rate"], 12)
                    self.assertTrue(oracle.agrees(one["rate"], outcome.answer))
            self.assertTrue(oracle.create_game(self.EXERCISE, dealt).finish([one["rate"] for one in attacks]).won)

    def test_the_interval_decides(self):
        # Worked out with the Wilson formula, z = 5 and 1000 sessions: spread = 25/1000 = 0.025.
        # At the rate 0.5: middle = 0.5125/1.025 = 0.5, reach = sqrt(0.00625 + 0.00015625)/1.025 = 0.078087.
        for prediction, measured, right in ((0.5780, 0.5, True), (0.5782, 0.5, False), (0.4220, 0.5, True), (0.4218, 0.5, False),
                                            (0.0243, 0, True), (0.0245, 0, False), (-0.01, 0, False), (1.01, 1, False), (50, 0.5, False)):
            self.assertEqual(oracle.agrees(prediction, measured), right, (prediction, measured))

    def test_a_right_rate_practically_always_fits_and_a_careless_one_never(self):
        for attack in oracle.TELLING[::4]:
            rate = oracle.true_rate(*attack)
            self.assertGreater(chance_of_agreement(rate, rate), 1 - 2e-6)
            for name, careless in oracle.careless_rates(*attack).items():
                self.assertLess(chance_of_agreement(careless, rate), 1e-12, (attack, name))

    def test_every_game_has_different_attacks_and_a_telling_one(self):
        for _ in range(2000):
            attacks = [tuple(one[fact] for fact in FACTS) for one in oracle.draw_attacks()]
            self.assertEqual(len(set(attacks)), oracle.ATTACKS)
            self.assertTrue(set(attacks) <= set(oracle.FAIR))
            self.assertTrue(set(attacks) & set(oracle.TELLING))

    def test_a_card_that_was_asked_about_the_right_challenge_gives_the_right_answer(self):
        key = bytes(16)
        self.assertEqual(oracle.registers(key, bytes(8), 16), oracle.registers(key, bytes(8), 16))
        self.assertNotEqual(oracle.registers(key, bytes(8), 16), oracle.registers(key, bytes([1] * 8), 16))
        self.assertEqual(oracle.pick_bits(0b1100, 0b1010, 0b0101) & 0b1111, 0b0110)
        # When as many errors as rounds are allowed, everybody is accepted.
        self.assertTrue(all(oracle.session_is_accepted(key, 6, 3, 6) for _ in range(200)))


if __name__ == "__main__":
    unittest.main()
