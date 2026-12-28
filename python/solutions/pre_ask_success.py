def acceptance_rate(rounds, pre_asked, allowed):
    chances = [1.0]  # chances[e] is the chance of exactly e wrong answers so far
    for number in range(rounds):
        # Asked in advance: the guessed challenge is right half of the time. If not, the attacker
        # guesses the answer, and that is wrong half of the time. Not asked: it always guesses.
        wrong = 1 / 4 if number < pre_asked else 1 / 2
        # After one more round there are e errors if there were e before and this answer is right,
        # or if there were e - 1 before and this answer is wrong.
        chances = [same * (1 - wrong) + one_less * wrong
                   for same, one_less in zip(chances + [0], [0] + chances)]
    # The verifier accepts any number of errors up to the limit.
    return sum(chances[:allowed + 1])


def predict(scenario) -> list[float]:
    return [acceptance_rate(attack["rounds"], attack["pre_asked"], attack["tolerated_errors"])
            for attack in scenario.info()["attacks"]]
