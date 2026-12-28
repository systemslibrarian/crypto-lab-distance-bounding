/**
 * One deliberate mistake per entry, in the code that decides who wins the Challenge.
 * check-challenge-mutations.mjs applies them one at a time and requires the named test to fail.
 */
export const sourceFile = "src/challenge/pre-ask-success.ts";
export const testFile = "src/challenge";

const frame = "src/challenge/scenario-game.ts";
const byHand =
  "reproduces every attack that was worked out by hand, with real sessions";

export const mutations = [
  // The win and lose check.
  {
    name: "a game with a wrong prediction is won",
    owner: "is won only when every prediction is right",
    file: frame,
    before: "won: right === cases.length",
    after: "won: right >= cases.length - 1",
  },
  {
    name: "a wrong prediction counts as right",
    owner: "lets the interval decide",
    before: "low <= prediction &&",
    after: "low <= prediction ||",
  },
  // The lab's own outcome.
  {
    name: "the attacker asks about every round",
    owner: byHand,
    before: "      pre_asked,\n    );",
    after: "      rounds,\n    );",
  },
  {
    name: "no error is tolerated",
    owner: byHand,
    before: "toleratedErrors: tolerated_errors,",
    after: "toleratedErrors: 0 * tolerated_errors,",
  },
  {
    name: "the attacker always answers with a guess",
    owner: byHand,
    before: "const answer = attacker.answer(round, challenge, trip);",
    after:
      "const answer = { ...attacker.answer(round, challenge, trip), bit: randomBits(1)[0] };",
  },
];
