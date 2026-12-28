/**
 * Challenge game: how often does the verifier accept an attacker who asked in advance?
 *
 * Five attacks on the Hancke-Kuhn protocol, each with its own number of rounds, of rounds asked in
 * advance and of tolerated errors. The student predicts the acceptance rate. Then the lab runs
 * every attack in 1,000 sessions, each with a fresh nonce, and draws an interval around the rate.
 */
import type { StudentGame } from "crypto-lab-hidden-bit/experiments";

import {
  DEFAULT_CONFIG,
  DEFAULT_PROFILE,
  MafiaPreAskAttacker,
  mafiaRoundTrip,
  partialPreAskSuccess,
  proverOracle,
  recordRound,
  response,
  sessionRegisters,
  verifySession,
  type Bit,
} from "../db";
import {
  createScenarioGame,
  pick,
  randomBelow,
  type Outcome,
  type ScenarioRules,
} from "./scenario-game";

export const ATTACKS = 5;
/** Each attack is tried in this many sessions, every one with a new nonce. */
export const SESSIONS = 1000;
/** The interval reaches about this many standard deviations to both sides. */
const WIDTH = 5;
/** In one attack of each game, every careless rule is at least this far off. */
const CLEAR = 0.18;
const ROUNDS = [5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16] as const;
const SHAPE = "the acceptance rate as a number from 0 to 1, for example 0.25.";

export type Attack = {
  rounds: number;
  pre_asked: number;
  tolerated_errors: number;
};

/** The Wilson interval around a measured rate. It is wide enough to practically never miss. */
export function interval(rate: number): readonly [low: number, high: number] {
  const spread = (WIDTH * WIDTH) / SESSIONS;
  const middle = (rate + spread / 2) / (1 + spread);
  const reach =
    Math.sqrt(rate * (1 - rate) * spread + (spread * spread) / 4) /
    (1 + spread);
  return [Math.max(0, middle - reach), Math.min(1, middle + reach)];
}

export const rules: ScenarioRules<number> = {
  exercise: "pre-ask-success",
  noun: "attack",
  shape: `each is ${SHAPE}`,
  read(item, place) {
    if (typeof item !== "number" || !Number.isFinite(item))
      throw new Error(
        `Item ${place} of your list is not a number. Return ${SHAPE}`,
      );
    return item;
  },
  agrees(prediction, measured) {
    const [low, high] = interval(measured);
    return low <= prediction && prediction <= high;
  },
  say: (prediction) => `an acceptance rate of ${prediction.toFixed(4)}`,
  toWire: (value) => value,
};

/* ---------- Drawing the attacks ---------- */

/** The exact chance of being accepted. It is used only to choose the attacks, never to judge. */
function trueRate(n: number, g: number, x: number): number {
  const chance = partialPreAskSuccess(n, g, x);
  return Number(chance.n) / Number(chance.d);
}

/** The chance of at most `allowed` errors in `rounds` rounds that are each wrong with this chance. */
function atMost(allowed: number, rounds: number, wrong: number): number {
  let ways = 1;
  let sum = 0;
  for (let errors = 0; errors <= Math.min(allowed, rounds); errors += 1) {
    sum += ways * wrong ** errors * (1 - wrong) ** (rounds - errors);
    ways = (ways * (rounds - errors)) / (errors + 1);
  }
  return sum;
}

/** What a hurried student may write instead. */
export function carelessRates({
  rounds: n,
  pre_asked: g,
  tolerated_errors: x,
}: Attack): Readonly<Record<string, number>> {
  const late = n - g;
  return {
    threeQuartersInEveryRound: atMost(x, n, 1 / 4),
    oneHalfInEveryRound: atMost(x, n, 1 / 2),
    aRoundAskedInAdvanceIsAlwaysRight: atMost(x, late, 1 / 2),
    noErrorIsAllowed: 0.75 ** g * 0.5 ** late,
    exactlyTheToleratedNumberOfErrors:
      trueRate(n, g, x) - (x > 0 ? trueRate(n, g, x - 1) : 0),
    eachPartGetsTheWholeAllowance: atMost(x, g, 1 / 4) * atMost(x, late, 1 / 2),
  };
}

let lists: { fair: readonly Attack[]; telling: readonly Attack[] } | undefined;
/** All attacks with a rate from 0.1 to 0.9, and those where every careless rule is far off. */
export function attackLists(): NonNullable<typeof lists> {
  if (lists) return lists;
  const fair: Attack[] = [];
  const telling: Attack[] = [];
  for (const rounds of ROUNDS)
    for (let pre_asked = 0; pre_asked <= rounds; pre_asked += 1)
      for (
        let tolerated_errors = 0;
        tolerated_errors < rounds;
        tolerated_errors += 1
      ) {
        const attack = { rounds, pre_asked, tolerated_errors };
        const rate = trueRate(rounds, pre_asked, tolerated_errors);
        if (rate < 0.1 || rate > 0.9) continue;
        fair.push(attack);
        const rates = Object.values(carelessRates(attack));
        if (rates.every((one) => Math.abs(one - rate) >= CLEAR))
          telling.push(attack);
      }
  lists = { fair, telling };
  return lists;
}

/** Draw different attacks. One of them, at a random place, is a telling one. */
export function drawAttacks(): Attack[] {
  const { fair, telling } = attackLists();
  const chosen = [pick(telling)];
  while (chosen.length < ATTACKS) {
    const attack = pick(fair);
    if (!chosen.some((one) => sameAttack(one, attack)))
      chosen.splice(randomBelow(chosen.length + 1), 0, attack);
  }
  return chosen;
}
const sameAttack = (one: Attack, two: Attack): boolean =>
  one.rounds === two.rounds &&
  one.pre_asked === two.pre_asked &&
  one.tolerated_errors === two.tolerated_errors;

/* ---------- Running the sessions ---------- */

/** One random bit for each round. */
function randomBits(rounds: number): Bit[] {
  const bytes = crypto.getRandomValues(new Uint8Array(rounds));
  return Array.from(bytes, (byte): Bit => (byte & 1 ? 1 : 0));
}

/** Try one attack in many sessions and count how often the verifier accepts. */
function runAttack({
  rounds,
  pre_asked,
  tolerated_errors,
}: Attack): Outcome<number> {
  const key = crypto.getRandomValues(new Uint8Array(16));
  // This attacker stands near the verifier, so every answer is in time.
  const trip = mafiaRoundTrip(DEFAULT_CONFIG.mafia, DEFAULT_PROFILE.v);
  const parameters = {
    rounds,
    toleratedErrors: tolerated_errors,
    profile: DEFAULT_PROFILE,
    timingEnforced: true,
  };
  let accepted = 0;
  let wrong_answers = 0;
  let late_answers = 0;
  for (let session = 0; session < SESSIONS; session += 1) {
    const nonce = crypto.getRandomValues(new Uint8Array(8));
    const registers = sessionRegisters(key, nonce, rounds);
    // The attacker asks the card with guessed challenges before the verifier draws the real ones.
    const attacker = new MafiaPreAskAttacker(
      rounds,
      proverOracle(registers),
      randomBits(rounds),
      randomBits(rounds),
      pre_asked,
    );
    const records = randomBits(rounds).map((challenge, index) => {
      const round = index + 1;
      const answer = attacker.answer(round, challenge, trip);
      return recordRound(
        round,
        challenge,
        response(registers, round, challenge),
        answer,
      );
    });
    const verdict = verifySession(records, parameters);
    if (verdict.accepted) accepted += 1;
    wrong_answers += verdict.contentErrors;
    late_answers += verdict.lateRounds;
  }
  const rate = accepted / SESSIONS;
  const [interval_low, interval_high] = interval(rate);
  return {
    answer: rate,
    why: `The verifier accepted ${accepted} of ${SESSIONS} sessions. The interval around this rate goes from ${interval_low.toFixed(4)} to ${interval_high.toFixed(4)}.`,
    evidence: {
      accepted,
      sessions: SESSIONS,
      interval_low,
      interval_high,
      wrong_answers,
      late_answers,
    },
  };
}

/** Run all attacks, with a short pause after each one so that the page stays alive. */
export async function runAttacks(
  attacks: readonly Attack[],
): Promise<Outcome<number>[]> {
  const outcomes: Outcome<number>[] = [];
  for (const attack of attacks) {
    outcomes.push(runAttack(attack));
    await new Promise((resume) => setTimeout(resume, 0));
  }
  return outcomes;
}

/** One fresh game for the browser Challenge. */
export function createPreAskGame(
  attacks: readonly Attack[] = drawAttacks(),
): StudentGame<number[]> {
  return createScenarioGame(rules, {
    info: { sessions: SESSIONS, attacks: structuredClone(attacks) as Attack[] },
    names: attacks.map((_, place) => `attack ${place + 1}`),
    run: () => runAttacks(attacks),
  });
}
