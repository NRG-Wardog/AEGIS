# Generalization report

Development set: 600 documents, seed 20261218, used for repair.
Holdout: 300 documents, seed 777, generated after the compiler was frozen and
evaluated **once** with no subsequent tuning.

Holdout SHA-256: `56f58c96b00a1d870b71b2b2bf4efbf8d562d99b0957188b42be1b786463ee67`.

| Property | Development | Holdout |
|---|---:|---:|
| Documents | 600 | 300 |
| Compiled ready | 375 | 191 |
| Semantic errors | 0 | **0** |
| False authorizations | 0 | **0** |
| Accuracy among compiled | 100% | 100% |
| Coverage | 62.5% | 63.7% |

The holdout is a fresh random sample of the same generator and family
distribution, not a new linguistic distribution, and it is not human-authored.
It shows the repairs generalize across parameters and domains rather than
memorizing specific documents. It does not establish performance on unseen
natural-language styles.

Split policy for future work: the benchmark supports independent seeds
(`--seed`), so a sealed file can be generated and hashed before development.
That discipline was only partially followed here: the development set was
iterated on, and the holdout was created afterwards.
