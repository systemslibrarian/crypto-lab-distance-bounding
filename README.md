# crypto-lab-distance-bounding

Executable distance-bounding and relay-attack teaching lab with deterministic timing models.

## What It Is

A browser-only lesson in the gap between **authentication** and **proximity**. A
verifier can authenticate the key holder without establishing their exact physical location. Hancke and Kuhn's 2005 protocol closes that gap
by timing a rapid single-bit exchange, so the round trip itself bounds the
distance.

The lab runs the original one-nonce, verifier-nonce protocol on **exact BigInt
rational arithmetic**, computes every attack probability as an exact fraction,
and drives six actor views: an honest prover, an ordinary HMAC-SHA-256
challenge-response that relays successfully, a Hancke-Kuhn online relay, mafia
fraud by pre-asking, distance fraud by a dishonest distant key holder, and an honest
prover on a noisy channel. Four broken controls are available as switches:
nonce reuse, predictable challenges, disabled timing, and an invalid
processing-delay lower bound.

A Python **Challenge** follows. Students predict how often the pre-asking attacker is accepted.

## The protocol profile

Hancke and Kuhn 2005, §3.1, p. 69, with no variation:

```
V -> P : N_V                                     fresh, unpredictable, never reused
both   : R0 || R1 := h(K, N_V)                   two n-bit registers
for i = 1..n:
  V -> P : C_i in {0,1}                          unpredictable challenge bit
  P -> V : R_i^{C_i} in {0,1}                    immediate, from a 2-bit lookup
```

The paper's optional **prover-nonce** variant, where the registers come from
`h(K, N_V, N_P)` so neither nonce need be unpredictable, is **not implemented**.
It is named on the page, and the response-table grinding a prover-chosen nonce
would allow is listed among the limitations.

### The declared PRF instantiation

The paper does **not** mandate a primitive or a wire format. §3.2 says only that
`h` "may in a typical implementation be some form of secure (i.e. one-way and
collision-resistant) hash function", and that for larger `n` the registers may
come from "a secure pseudo random-bit generator seeded from the output of h".

This lab declares one instantiation and says so in the UI:

```
seed    = HMAC-SHA-256(K, DOMAIN || len(N_V) || N_V || len(n))
block_j = HMAC-SHA-256(seed, DOMAIN_EXPAND || be32(j))
R0 || R1 = first 2n bits of block_0 || block_1 || ...
```

Bits are taken most significant first within each byte; the first `n` are `R0`
and the next `n` are `R1`. SHA-256 and HMAC are hand-rolled so the model stays
synchronous and exactly replayable, and both are pinned against published
vectors: NIST's SHA-256 "examples with intermediate values" (the one-block and
two-block messages FIPS 180-4 Appendix A.2 points to) for SHA-256, RFC 4231 for
HMAC, plus an independent cross-check against Node's own implementation across
every padding boundary.

## Timing, in exact arithmetic

Grounded in Hancke and Kuhn §2, p. 68, equations (1) and (2), where `c` is the
propagation speed, `t_p` the one-way propagation time, `t_m` the measured round
trip and `t_d` the processing delay at the remote device:

```
(1)  d   = c (t_m - t_d) / 2
(2)  t_m = 2 t_p + t_d
```

Written here with `v` for the speed, `T` for the measured round trip and a
**trusted lower bound** `delta_lb` wherever the verifier must stand in for the
unknown `t_d`:

```
T_i   = tau_out + delta_P + tau_return
T_i   = 2D/v + delta_P                  symmetric direct path
Theta = 2R/v + delta_lb                 accept iff T_i <= Theta
D_hat = v (T_i - delta_lb) / 2          the displayed upper bound
```

**Units are abstract and declared by the scenario**: `v` is distance units per
time unit, `R` is distance units, every delay is time units. The default
profile uses `v = 1`, and the boundary is pinned by test: at `v = 1`, `R = 10`,
`delta_lb = 2` the threshold is exactly `22`, `T = 22` is accepted and `T = 23`
is rejected, with no rounding either side.

`D_hat` is a true upper bound **only while the prover cannot answer faster than
`delta_lb`**. If it can, the verifier subtracts delay that never happened and
the prover appears nearer than it is. That failure has its own executable
negative control, and the exact gain is `v (delta_lb - delta_actual) / 2`.

The distance-fraud actor commits to a response before it sees the challenge,
then begins the return transmission after challenge arrival. The model retains
both propagation legs and removes only the assumed processing delay. It does
not model a radio transmission scheduled before challenge arrival or the
physical synchronization needed for one.

**No browser or machine clock reaches a verdict.** `Date.now`,
`performance.now`, animation duration and real network latency are read nowhere
in the model; a unit test scans the model's own source to prove it, with a
positive control so the scan cannot pass by being broken, and a browser test
freezes and then skews both page clocks and requires the rendered transcript to
be byte-identical.

## Timing and content are checked separately

A late or missing answer is a **timing failure** and can never be absorbed by
the content-error allowance `x`. Any late round rejects the session even when
`x > 0`. Letting a late answer spend that allowance would turn a distance bound
back into an ordinary authentication exchange with extra steps, which is the
confusion the whole lab exists to undo.

## Exact probabilities

All computed as BigInt fractions; decimals appear beside them, never instead of
them. Hancke and Kuhn §3.4, p. 70 writes its two sums in terms of `k`, the
minimum number of correct responses; these are the same statements with
`x = n - k` tolerated errors.

| Quantity                       | Formula                                                      |
| ------------------------------ | ------------------------------------------------------------ |
| Mafia pre-ask                  | `4^-n * sum_{e=0..x} C(n,e) 3^(n-e)`                         |
| Blind responder                | `2^-n * sum_{e=0..x} C(n,e)`                                 |
| Partial pre-ask, `g` pre-asked | exact convolution over the two error counts                  |
| Distance fraud                 | `2^-h * sum_{e=0..min(x,h)} C(h,e)`, on the **realized** `h` |
| Honest false rejection         | `sum_{e=x+1..n} C(n,e) eps^e (1-eps)^(n-e)`                  |
| `q` fresh-nonce attempts       | `1 - (1-P)^q`                                                |

Pinned fixtures, each checked against exhaustive enumeration through `n = 8`:

| Case                                       | Exact value         |
| ------------------------------------------ | ------------------- |
| Mafia `n=8, x=0`                           | `6561/65536`        |
| Mafia `n=8, x=1`                           | `24057/65536`       |
| Blind `n=8, x=1`                           | `9/256`             |
| Partial pre-ask `n=8, g=4, x=0`            | `81/4096`           |
| Distance fraud `h=5, x=1`                  | `3/16`              |
| Honest `n=8, x=1, eps=1/8` acceptance      | `12353145/16777216` |
| Honest `n=8, x=1, eps=1/8` false rejection | `4424071/16777216`  |

Distance fraud is reported on the **realized** register distance
`h = HammingDistance(R0, R1)` for the session in front of you, with the ideal
ensemble average over `h ~ Binomial(n, 1/2)` shown beside it and never instead
of it. An average cannot tell a learner whether this session is the weak one.

`1 - (1-P)^q` is **refused** when the nonce is reused: the attempts are not
independent, and the function takes that independence as an explicit argument
rather than assuming it.

The independent-noise sampler realizes the displayed rational `eps` exactly:
it rejection-samples a uniform integer in `0..d-1` for reduced `eps = n/d` and
flips on exactly `n` outcomes. It does not silently replace `eps` by
`floor(eps * 2^k) / 2^k`. To keep an editable browser input bounded, `d` may be
at most `2^32`.

## Challenge: How Often Is the Attacker Accepted?

The [Challenge panel](https://systemslibrarian.github.io/crypto-lab-distance-bounding/#challenge) lets students write and run Python in the page. It has one exercise, at advanced level.

| The program receives                                                                             | It must return                                                                   |
| ------------------------------------------------------------------------------------------------ | -------------------------------------------------------------------------------- |
| five attacks, each with the number of rounds, of rounds asked in advance and of tolerated errors | a list of five numbers: how often the verifier accepts the attacker, from 0 to 1 |

A game is won only when all answers agree with the lab. The lab computes no outcome before it has the answers. It then runs every attack in 1,000 sessions with the protocol code of this page. A prediction is right when it lies inside a wide interval around the measured rate.

| Program                                     | Predicted wins   | Why                                                                                         |
| ------------------------------------------- | ---------------- | ------------------------------------------------------------------------------------------- |
| The worked solution                         | every game       | It adds up the chances of 0, 1, 2 and more errors, round by round.                          |
| The starter, which returns 0 for everything | none             | Every rate in a game is at least 0.1.                                                       |
| A program that uses 3/4 in every round      | none             | In every game one attack shows that rounds that were not asked in advance are only guessed. |
| The best constant for all five              | about 1 in 3,000 | No single number fits five different attacks.                                               |

The page counts wins over 10 to 20 fresh games and shows the success rate with a 95% interval. An exception, a wrong return type or a timeout stops the run as an error and is never counted as a win. A right formula does not lose by bad luck: the interval is a Wilson interval with z = 5 and misses the true rate less than twice in a million attacks.

The rules of the game are in `src/challenge/pre-ask-success.ts`. Python runs in the browser with Pyodide, which is served from this site and is loaded only after the first run.

**Python kit.** The panel links to `distance-bounding-python-kit.zip`, which plays the same game on your own computer. It needs Python 3.10 or newer and nothing else. The kit leaves out the timing check, because this attacker is always in time. Its source is in [`python/`](python/), with its own [README](python/README.md).

## The attacker knowledge boundary

The relay and mafia actors receive a `ProverOracle` — one function answering one
challenge in one round — and nothing else. They never receive the key, the
registers or the verifier's expected bits, there is no module-level state
holding any of those, and a unit test reads the attack module's own source to
confirm it imports no register derivation. A further test runs the complete
mafia attack against an oracle built from a key the attack code never sees.

The ordinary-authentication contrast separately computes
`HMAC-SHA-256(K, domain || challenge)`. Its relay receives only the challenge
oracle, returns the genuine tag, and has no key. A changed-tag negative control
fails authentication. This is a bounded comparison transcript, not a complete
deployed authentication protocol.

**Distance fraud is kept separate on purpose.** A distance-fraud actor _is_ the
legitimate key holder behaving dishonestly at a distance. It is not a relay,
there is no third party, and calling it mafia fraud — which several informal
accounts do — misdescribes both the attacker and the defence.

## What this lab does not do

- It is an **arithmetic and event simulator**, not ranging hardware, and it
  contains no radio.
- It **does not establish physical location** and **does not measure nanosecond
  radio propagation**. Real transcripts can still reveal location information through timing. This simulator does not evaluate location privacy.
- The exact probabilities assume ideal independent PRF output bits, a fresh
  unpredictable verifier nonce, and unpredictable challenges. Where an
  experiment breaks one of those, the page retires the inapplicable formula and
  prints only a newly justified exact case, if one exists.
- A **prover-chosen nonce** may allow response-table grinding. Named, not
  modelled.
- Real jitter, multipath, non-line-of-sight propagation, interference,
  correlated or bursty errors and radio capture effects are **not modelled**.
  The noise model flips each response bit independently, which real channels do
  not.
- The distance-fraud timing model keeps both propagation legs, begins the return
  trip after challenge arrival, and omits only processing delay. Scheduled
  pre-transmission and physical synchronization attacks are outside it.
- **Early-detect and late-commit** behaviour depends on physical-layer symbol
  timing and sits outside the executable core (Clulow et al. 2006).
- **Terrorist fraud**, collusion, localisation and production parameter
  selection are out of scope.
- **Brands-Chaum is referenced for comparison only** and is not implemented.
- Looking random is not evidence of pseudorandomness. The lab runs no
  statistical test that could be mistaken for a proof.

## Primary sources

Read rather than summarised; the sections used are listed on the page itself.

- **G. P. Hancke and M. G. Kuhn, "An RFID Distance Bounding Protocol",
  SecureComm 2005, Athens, 5-9 September 2005, pp. 67-73, IEEE Computer Society
  Press, ISBN 0-7695-2369-2.**
  [PDF](https://www.cl.cam.ac.uk/~mgk25/sc2005-distance.pdf). §2 p. 68
  equations (1) and (2); §3.1 p. 69 the protocol, the 3/4 per-round bound and
  the prover-nonce variant; §3.2 p. 70 the function `h` and its parameters;
  §3.4 p. 70 the false-accept and false-reject sums.
- **S. Brands and D. Chaum, "Distance-Bounding Protocols", EUROCRYPT '93, LNCS
  765, pp. 344-359.**
  [PDF](https://link.springer.com/content/pdf/10.1007/3-540-48285-7_30.pdf).
  Comparison only.
- **J. Clulow, G. P. Hancke, M. G. Kuhn and T. Moore, "So Near and Yet So Far:
  Distance-Bounding Attacks in Wireless Networks", ESAS 2006.**
  [PDF](https://www.cl.cam.ac.uk/~mgk25/esas2006-distance.pdf). Early-detect
  and late-commit, named and left outside the executable core.
- **G. Avoine, M. A. Bingöl, S. Kardaş, C. Lauradoux and B. Martin, "A Framework
  for Analyzing RFID Distance Bounding Protocols", Journal of Computer
  Security, vol. 19, no. 2, 2011, pp. 289-317, DOI
  [10.3233/JCS-2010-0408](https://doi.org/10.3233/JCS-2010-0408).**
  [PDF](https://sites.uclouvain.be/security/download/papers/AvoineBKLM-2010-jcs.pdf).
  The adversary vocabulary, including the separation of mafia fraud from
  distance fraud.
- **O. Kara, S. Kardaş, M. A. Bingöl and G. Avoine, "Optimal Security Limits of
  RFID Distance Bounding Protocols".**
  [PDF](https://research.sabanciuniv.edu/id/eprint/15328/1/optimal.pdf).
  Security limits for bitwise fast-phase protocols with no final signature,
  the class this protocol belongs to.
- **D. Singelée and B. Preneel, "Distance Bounding in Noisy Environments".**
  [PDF](https://cosicdatabase.esat.kuleuven.be/backend/publications/files/conferencepaper/919).
  Tolerating channel errors without handing the attacker the allowance.
- **NIST, Cryptographic Standards and Guidelines, "Examples with Intermediate
  Values": SHA-256.**
  [Page](https://csrc.nist.gov/projects/cryptographic-standards-and-guidelines/example-values),
  [PDF](https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Standards-and-Guidelines/documents/examples/SHA256.pdf).
  The one-block (`"abc"`) and two-block SHA-256 digests pinned in
  `src/db/sha256.test.ts`.

**Standards reviewed 15 November 2026:** the SHA-256 vectors were previously
credited to "FIPS 180-4 Appendix B".
[FIPS 180-4](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.180-4.pdf) prints
no example digests: its Appendix B is the reference list, and its Appendix A.2
points to the NIST examples page above, which is where the one-block and
two-block digests come from.

**Citations reviewed 15 November 2026:** the Avoine, Bingöl, Kardaş, Lauradoux
and Martin framework paper was previously cited as "Journal of Computer
Security, 2010". Resolving its DOI gives the journal issue: _Journal of
Computer Security_ 19(2), 2011, pp. 289-317. The 2010 in the DOI string and in
the authors' preprint file name is not the issue year.

## Build and verify

Node 22, 24 or 26 and newer:

```sh
npm ci
npm run ci              # format, typecheck, lint, Python kit, coverage, build
npx playwright install chromium
npm run test:claims     # browser claims, recomputed independently
npm run test:a11y       # axe, contrast and reflow, pinned dark palette
npm run test:mutations  # clean-baseline source mutations
```

Coverage thresholds for `src/db/**` are statements 95, branches 90, functions
95 and lines 95; the suite runs above all four. The browser claim tests
recompute the threshold, the round trips, the register distance and every
displayed probability with arithmetic written inside the test file, so a figure
is checked against an independent computation rather than against the code that
produced it. Fifteen source mutations must each build, move the bundle bytes,
fail one **named** owning assertion as an ordinary test failure, restore byte
for byte, rebuild to the baseline digest and pass again.

The Challenge adds:

- 11 unit tests: scenarios worked out by hand and run with the lab's own code, the win and lose check, fresh scenarios, and every refused answer.
- 16 tests of the Python kit, which run with `npm test` and need only Python 3.10 or newer.
- 13 browser tests that run real Python in the page, with an axe check of the finished panel at three widths.
- `npm run test:challenge-mutations`, which makes 5 deliberate mistakes in the rules, one at a time, and requires a named test to fail for each. The record is `mutation-evidence-challenge.json`.

### Theming

The lab follows the fleet contract: one dark theme is pinned in the root HTML,
with no toggle and no stored or operating-system preference that can change it.
The accessibility gate scans that same pinned palette under both dark and light
OS preferences so a stray media-query branch cannot escape.

---

_One of the browser demos in the [Crypto Lab](https://crypto-lab.systemslibrarian.dev/) suite._

_"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31_

## Further reading

<!-- BEGIN GENERATED FURTHER READING -->

The research papers and specifications behind this lab: where each construction comes from, the attacks and analyses that test it, and the standards it follows. Each note says what that source adds to this lab.

- **Original distance-bounding construction.** Stefan Brands, David Chaum. Distance-Bounding Protocols. Advances in Cryptology — EUROCRYPT ’93, 1994, pp. 344-359. [doi:10.1007/3-540-48285-7_30](https://doi.org/10.1007/3-540-48285-7_30). The EUROCRYPT ’93 extended abstract in its 1994 proceedings edition.
- **Relay attack on contactless smartcards.** Ziv Kfir, Avishai Wool. Picking Virtual Pockets using Relay Attacks on Contactless Smartcard Systems. First International Conference on Security and Privacy for Emerging Areas in Communications Networks (SecureComm 2005), IEEE, 2005, pp. 47-58. [doi:10.1109/SECURECOMM.2005.32](https://doi.org/10.1109/SECURECOMM.2005.32). Builds a two-device relay, a leech up to 50 cm from the victim card and a ghost up to 50 m from the reader, that works whatever security protocol the card runs: the kind of relay that Experiment 2 passes through an ordinary authenticated exchange and Experiment 3 stops on timing.
- **The protocol this lab runs.** Gerhard P. Hancke, Markus G. Kuhn. An RFID Distance Bounding Protocol. First International Conference on Security and Privacy for Emerging Areas in Communications Networks (SecureComm 2005), IEEE, 2005, pp. 67-73. [doi:10.1109/SECURECOMM.2005.56](https://doi.org/10.1109/SECURECOMM.2005.56). Proposes the protocol the rapid-bit experiments here run, a timed challenge-response exchange whose measured round trip bounds the token's distance, as a countermeasure to relay attacks on contactless tokens, aimed at simple low-power hardware and noisy channels.
- **Fraud terminology and adversary framework.** Gildas Avoine, Muhammed Ali Bingöl, Süleyman Kardaş, Cédric Lauradoux, Benjamin Martin. A Framework for Analyzing RFID Distance Bounding Protocols. Journal of Computer Security 19(2), 2011, pp. 289-317. [doi:10.3233/JCS-2010-0408](https://doi.org/10.3233/JCS-2010-0408). Sets out one terminology for the frauds, the adversary and the prover, the vocabulary this lab uses to keep mafia fraud by an outsider (Experiment 4) apart from distance fraud by the key holder (Experiment 5).
- **Distance bounding on a noisy channel.** Dave Singelée, Bart Preneel. Distance Bounding in Noisy Environments. Security and Privacy in Ad-hoc and Sensor Networks (ESAS 2007), LNCS 4572, Springer, 2007, pp. 101-115. [doi:10.1007/978-3-540-73275-4_8](https://doi.org/10.1007/978-3-540-73275-4_8). Studies distance bounding in noisy environments, the setting of Experiment 6, where the page reports exact honest acceptance and false rejection for a tolerated error count x.
- **Distance-bounding attacks below the protocol.** Jolyon Clulow, Gerhard P. Hancke, Markus G. Kuhn, Tyler Moore. So Near and Yet So Far: Distance-Bounding Attacks in Wireless Networks. Security and Privacy in Ad-Hoc and Sensor Networks (ESAS 2006), LNCS 4357, Springer, 2006, pp. 83-97. [doi:10.1007/11964254_9](https://doi.org/10.1007/11964254_9). Describes distance-bounding attacks in wireless networks, including the early-detect and late-commit physical-layer tricks this lab names but leaves outside its executable model.
- **Distance hijacking.** Cas Cremers, Kasper Bonne Rasmussen, Benedikt Schmidt, Srdjan Čapkun. Distance Hijacking Attacks on Distance Bounding Protocols. 2012 IEEE Symposium on Security and Privacy, IEEE, 2012, pp. 113-127. [doi:10.1109/SP.2012.17](https://doi.org/10.1109/SP.2012.17). Defines distance hijacking, a fourth type of attack beside distance, mafia and terrorist fraud, and shows that many proposed distance-bounding protocols are open to it: the next step after the frauds of Experiments 4 and 5.
- **SHA-256 component.** National Institute of Standards and Technology (US). Secure Hash Standard (SHS). FIPS 180-4, NIST, 2015. [doi:10.6028/NIST.FIPS.180-4](https://doi.org/10.6028/NIST.FIPS.180-4). The hash-function specification used by the transcript examples.

<!-- END GENERATED FURTHER READING -->

The page and this list share `src/reading.json`. Run `npm run reading:write` in the application directory after editing it; the build runs `npm run reading:check`. [The verification record](docs/doi-verification.json) records bibliographic metadata and editions. Existing cryptographic code and dated research claims are unchanged.

## Related demos

<!-- BEGIN GENERATED RELATED DEMOS -->

- [Exposure Notification](https://systemslibrarian.github.io/crypto-lab-exposure-notification/)
- [TESLA Broadcast](https://systemslibrarian.github.io/crypto-lab-tesla-broadcast/)
- [Passport Key](https://systemslibrarian.github.io/crypto-lab-passport-key/)
- [DH MITM](https://systemslibrarian.github.io/crypto-lab-diffie-hellman-mitm/)
- [MAC Race](https://systemslibrarian.github.io/crypto-lab-mac-race/)

<!-- END GENERATED RELATED DEMOS -->
