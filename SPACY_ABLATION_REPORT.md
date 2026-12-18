# spaCy ablation report

The offline compiler uses spaCy's `PhraseMatcher` to match registered operation
names in a clause. `AEGIS_SPACY=0` disables that matcher and leaves the
deterministic token/stem matcher, which is the fallback the compiler already
uses when the phrase matcher finds nothing.

Same 600-document benchmark, same reference semantics, same machine:

| Mode | Compiled ready | Semantic errors | False authorizations | Coverage | Accuracy among compiled |
|---|---:|---:|---:|---:|---:|
| With spaCy | 375 | 0 | 0 | 62.5% | 100% |
| Without spaCy (`AEGIS_SPACY=0`) | 375 | 0 | 0 | 62.5% | 100% |

Conclusion: **spaCy contributes nothing measurable on this benchmark.** The
token matcher recognizes every operation the phrase matcher does, because
operation names are short underscore identifiers. This does not prove spaCy is
useless for other namings (synonyms, multi-word aliases), but no such benefit is
demonstrated here. The dependency remains optional for the offline path and is
now measurable rather than assumed.
