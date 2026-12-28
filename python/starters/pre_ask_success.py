def predict(scenario) -> list[float]:
    info = scenario.info()
    print("Each attack is tried in", info["sessions"], "sessions.")

    answers = []
    for number, attack in enumerate(info["attacks"], 1):
        rounds = attack["rounds"]              # how many timed rounds a session has
        pre_asked = attack["pre_asked"]        # in this many of them the attacker asked the card in advance
        allowed = attack["tolerated_errors"]   # the verifier accepts up to this many wrong answers
        print("attack", number, "-", rounds, "rounds,", pre_asked, "asked in advance,", allowed, "errors allowed")
        # TODO: in which part of the sessions does the verifier accept the attacker?
        # For now this says that the attacker is never accepted.
        answers.append(0.0)

    return answers  # one acceptance rate for each attack, in the same order
