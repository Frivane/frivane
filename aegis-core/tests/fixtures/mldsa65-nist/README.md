# ML-DSA-65 NIST ACVP vector

Official source: https://github.com/usnistgov/ACVP-Server/tree/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/ML-DSA-keyGen-FIPS204

Taken: `seed` from `prompt.json` and `pk`, `sk` from `expectedResults.json`,
group 2, test 26, ML-DSA-65. The hex is decoded into binary bytes.
This is published test data, not working secrets.
The key is reproduced through the stable `PqdsaKeyPair::from_seed`.
The public `sign` API does not let the caller set the randomness: a deterministic
signature KAT cannot be reproduced through it. The signature is checked by
round-trip and negative tests.

The full notice from the License section of the README of the same commit is kept
verbatim in `NIST-NOTICE.md`. The data source is the National Institute of
Standards and Technology (NIST).
