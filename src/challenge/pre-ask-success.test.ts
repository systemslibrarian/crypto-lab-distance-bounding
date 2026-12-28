import { describe, expect, it } from "vitest";

import fixture from "../../python/fixtures/pre_ask_success.json";
import {
  attackLists,
  carelessRates,
  createPreAskGame,
  drawAttacks,
  interval,
  rules,
  runAttacks,
  SESSIONS,
  type Attack,
} from "./pre-ask-success";

/** Attacks with rates worked out by hand as fractions. The Python kit reproduces the same file. */
const byHand = fixture.games;
const facts = ({ rounds, pre_asked, tolerated_errors }: Attack): Attack => ({
  rounds,
  pre_asked,
  tolerated_errors,
});

/** A student's program, written again here: the chance of 0, 1, 2, ... errors, round by round. */
function predict(
  { rounds, pre_asked, tolerated_errors }: Attack,
  knowsBlindRounds = true,
): number {
  const chances = [1];
  for (let round = 0; round < rounds; round += 1) {
    const wrong = round < pre_asked || !knowsBlindRounds ? 1 / 4 : 1 / 2;
    chances.push(0);
    for (let errors = chances.length - 1; errors > 0; errors -= 1)
      chances[errors] =
        chances[errors] * (1 - wrong) + chances[errors - 1] * wrong;
    chances[0] *= 1 - wrong;
  }
  return chances
    .slice(0, tolerated_errors + 1)
    .reduce((sum, one) => sum + one, 0);
}

describe("Pre-ask success Challenge", () => {
  it("reproduces every attack that was worked out by hand, with real sessions", async () => {
    expect(byHand).toHaveLength(2);
    for (const attacks of byHand) {
      const outcomes = await runAttacks(attacks.map(facts));
      attacks.forEach((one, place) => {
        expect(predict(one), one.why).toBeCloseTo(one.rate, 12);
        expect(rules.agrees(one.rate, outcomes[place].answer), one.why).toBe(
          true,
        );
        expect(outcomes[place].evidence).toMatchObject({
          sessions: 1000,
          late_answers: 0,
        });
      });
    }
  });

  it("lets the interval decide", () => {
    // Worked out with the Wilson formula, z = 5 and 1000 sessions: spread = 25/1000 = 0.025.
    // At the rate 0.5: middle = 0.5125/1.025 = 0.5, reach = sqrt(0.00625 + 0.00015625)/1.025 = 0.078087.
    const cases: [prediction: number, measured: number, right: boolean][] = [
      [0.578, 0.5, true],
      [0.5782, 0.5, false],
      [0.422, 0.5, true],
      [0.4218, 0.5, false],
      [0.0243, 0, true],
      [0.0245, 0, false],
      [-0.01, 0, false],
      [1.01, 1, false],
      [50, 0.5, false],
    ];
    for (const [prediction, measured, right] of cases)
      expect(
        rules.agrees(prediction, measured),
        `${prediction} at ${measured}`,
      ).toBe(right);
    expect(rules.read(0, 1)).toBe(0);
    for (const item of ["0.25", null, true, [0.25], Number.NaN])
      expect(() => rules.read(item, 3)).toThrow(
        /^Item 3 of your list is not a number/,
      );
  });

  it("is won in fresh games by the right sum, and never with three quarters in every round", async () => {
    for (let trial = 0; trial < 5; trial += 1) {
      const attacks = drawAttacks();
      const game = createPreAskGame(attacks);
      const info = (await game.oracles.info(null)) as unknown as {
        attacks: Attack[];
      };
      expect(info).toEqual({ sessions: SESSIONS, attacks });
      expect(
        await game.finish(
          game.parseResult(info.attacks.map((one) => predict(one))),
        ),
      ).toMatchObject({ won: true, title: "All 5 predictions are right" });
      const careless = createPreAskGame(attacks);
      const lost = await careless.finish(
        careless.parseResult(attacks.map((one) => predict(one, false))),
      );
      expect(lost.won).toBe(false);
      expect(lost.detail).toMatch(
        /^Your program predicted an acceptance rate of [01]\.\d{4}\. The verifier accepted \d+ of 1000 sessions\. The interval around this rate goes from 0\.\d{4} to [01]\.\d{4}\./,
      );
    }
  }, 30_000);

  it("draws different attacks, and one of them is far from every careless rule", () => {
    const { fair, telling } = attackLists();
    expect([fair.length, telling.length]).toEqual([553, 91]);
    // A careless rate is at least 0.18 off. The interval takes at most 0.0781 of that, and the
    // rest is more than 6 standard deviations of the measured rate.
    const [low, high] = interval(0.5);
    expect(0.18 - (high - low) / 2).toBeGreaterThan(
      6 * Math.sqrt(0.25 / SESSIONS),
    );
    for (const one of telling)
      for (const rate of Object.values(carelessRates(one)))
        expect(Math.abs(rate - predict(one))).toBeGreaterThanOrEqual(
          0.18 - 1e-9,
        );
    const text = (one: Attack): string => Object.values(facts(one)).join();
    const [allFair, allTelling] = [
      new Set(fair.map(text)),
      new Set(telling.map(text)),
    ];
    for (let draw = 0; draw < 2000; draw += 1) {
      const drawn = drawAttacks().map(text);
      expect(new Set(drawn).size).toBe(5);
      expect(drawn.every((one) => allFair.has(one))).toBe(true);
      expect(drawn.some((one) => allTelling.has(one))).toBe(true);
    }
  });

  it("accepts everybody when as many errors as rounds are allowed", async () => {
    const [all] = await runAttacks([
      { rounds: 6, pre_asked: 3, tolerated_errors: 6 },
    ]);
    expect(all.answer).toBe(1);
    expect(all.why).toBe(
      "The verifier accepted 1000 of 1000 sessions. The interval around this rate goes from 0.9756 to 1.0000.",
    );
  });
});
