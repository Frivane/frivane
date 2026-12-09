# Вектор ML-DSA-65 NIST ACVP

Официальный источник: https://github.com/usnistgov/ACVP-Server/tree/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/ML-DSA-keyGen-FIPS204

Взяты `seed` из `prompt.json` и `pk`, `sk` из `expectedResults.json`,
группа 2, тест 26, ML-DSA-65. Hex декодирован в бинарные байты.
Это опубликованные тестовые данные, не рабочие секреты.
Ключ воспроизводится через стабильный `PqdsaKeyPair::from_seed`.
Публичный API `sign` не позволяет задать случайность: детерминированный
KAT подписи через него не воспроизводится. Подпись проверяется круговыми
и отрицательными тестами.

Полное уведомление из раздела License README того же коммита сохранено
дословно в `NIST-NOTICE.md`. Источник данных — National Institute of
Standards and Technology (NIST).
