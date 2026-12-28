import starter from "../python/starters/pre_ask_success.py?raw";
import solution from "../python/solutions/pre_ask_success.py?raw";
import { mountScenarioPanel } from "./challenge/panel";
import { createPreAskGame } from "./challenge/pre-ask-success";

export function mountDistanceBoundingChallenge(panel: HTMLElement): void {
  mountScenarioPanel(panel, {
    lab: "distance-bounding",
    level: "Advanced",
    goal: "Predict how often a verifier accepts an attacker who asked the real card in advance.",
    intro:
      'Above you can run one session with the attack "Mafia fraud: pre-ask a remote prover". One session shows only luck. Now you get five attacks with different numbers of rounds, of pre-asked rounds and of tolerated errors. You write the formula for the chance of success. Then the lab runs every attack in 1000 sessions and counts how often the verifier accepts.',
    rules:
      "Every game has 5 new attacks. You win a game when all 5 predictions are right. A program that always returns the same number wins about 1 game in 3000. A right formula does not lose by bad luck: the interval misses the true rate less than twice in a million attacks. An exception, a wrong return type or a timeout stops the run as an error, and an error is never counted as a win.",
    exercise: {
      id: "pre-ask-success",
      label: "Ask first, answer later",
      description:
        "In every round the verifier sends one random challenge bit and accepts only an answer that arrives in time. The real card is too far away for that. So the attacker asks the card before the session, with guessed challenges. Then it stands close to the verifier and answers from memory, or it guesses. The verifier accepts the session when the number of wrong answers is not above the limit.",
      inputHint:
        "Return a list of 5 numbers from 0 to 1, in the order of the attacks. Write 0.25 for 25 percent.",
      apiHint:
        'def predict(scenario) -> list[float]. Call scenario.info() with nothing between the parentheses. It returns a dictionary with "sessions" and "attacks". Each attack has "rounds", the number of rounds in a session, "pre_asked", the number of rounds in which the attacker asked the card in advance, and "tolerated_errors", the largest number of wrong answers that the verifier accepts.',
      explanation:
        "The success rate at the top is the percentage of fresh games for which all your predictions were right. It is not the success rate of the attacker. It shows that your formula describes this attack on this protocol, with modeled time. It says nothing about real radio hardware or about other attacks.",
      card: {
        construction:
          "The card and the verifier share a key. For every session they make two secret bits for each round: one is the answer to challenge 0, the other is the answer to challenge 1. The card answers each round only once and then forgets the other bit. The attacker never sees the key.",
        game: 'The attacker guesses the challenges for the first "pre_asked" rounds and gets the card’s answers to these guesses. In the other rounds it knows nothing. All its answers arrive in time. Your prediction is right when it lies in the Wilson interval around the measured rate. The interval is 5 standard deviations wide on each side, at most 0.08.',
        budget:
          "Reading the facts is free, and you may do it up to 8 times. You get one list of answers per game.",
        predict:
          "Look at one round only. The attacker asked the card in advance with a guessed challenge. What is the chance that its answer to the real challenge is right? Count both cases: the guess was right, and the guess was wrong.",
        notes: [
          "A wrong answer may happen in any round. The limit counts the wrong answers of the whole session.",
          "The verifier also accepts fewer errors than the limit.",
          "There is a new nonce in every session, so nothing that the attacker learned before is useful.",
        ],
        links: [
          {
            href: "https://doi.org/10.1109/SECURECOMM.2005.56",
            label: "Hancke and Kuhn: an RFID distance bounding protocol",
          },
          {
            href: "https://doi.org/10.1007/978-3-540-73275-4_8",
            label:
              "Singelée and Preneel: distance bounding in noisy environments",
          },
        ],
      },
      starter,
      solution,
      solutionTitle: "Two kinds of rounds, one common limit.",
      prediction: "Every fresh game is won: 100% success.",
      solutionExplanation:
        "In a pre-asked round the guessed challenge is right half of the time, and then the stored answer is right. In the other half the attacker has only the useless answer and must guess, which is right half of the time. Together that is three quarters. In a round without pre-asking it is one half. The program goes through the rounds one by one and keeps the chance of every possible number of errors. At the end it adds the chances of all numbers up to the limit. This is needed because the limit belongs to the whole session: errors from both kinds of rounds use the same allowance.",
      createGame: () => createPreAskGame(),
    },
    returnShape:
      "In this lab, <code>predict(scenario)</code> returns a list of 5 numbers, for example <code>return [0.1, 0.5, 0.25, 0.8, 0.4]</code>.",
    classroom: {
      steps: [
        "Run the starter without changing it. Take the attack with the fewest rounds and work out the chance that the attacker makes no error at all.",
        "Write down your five predictions, first as rough guesses, before you change the program.",
        "Finish the program and compare your measured success with your prediction.",
        "Change the solution so that every round counts as pre-asked. Find the attack with the largest mistake and explain it.",
        "A noisy channel forces a verifier to accept 2 errors. Find out how many rounds it needs so that an attacker who pre-asks every round succeeds less than once in 1000 sessions.",
      ],
      handIn:
        "Hand in your program, the exported results and your answers to the last two steps.",
    },
  });
}
