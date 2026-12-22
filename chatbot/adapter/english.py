"""Controlled-English vocabulary shared by the offline grammar."""

import re

NUMBER_UNITS = {
    "zero": 0,
    "one": 1,
    "two": 2,
    "three": 3,
    "four": 4,
    "five": 5,
    "six": 6,
    "seven": 7,
    "eight": 8,
    "nine": 9,
    "ten": 10,
    "eleven": 11,
    "twelve": 12,
    "thirteen": 13,
    "fourteen": 14,
    "fifteen": 15,
    "sixteen": 16,
    "seventeen": 17,
    "eighteen": 18,
    "nineteen": 19,
    "twenty": 20,
    "thirty": 30,
    "forty": 40,
    "fifty": 50,
    "sixty": 60,
    "seventy": 70,
    "eighty": 80,
    "ninety": 90,
}
NUMBER_WORD = r"(?:" + "|".join([*NUMBER_UNITS, "hundred", "thousand"]) + ")"
# Up to five number words in a row, e.g. "one hundred and ..." without the "and".
NUMBER_PHRASE = NUMBER_WORD + r"(?:\s+" + NUMBER_WORD + r"){0,4}"
NUMBER_RUN = re.compile(r"\b(" + NUMBER_PHRASE + r")\b", re.I)


def number_words_value(raw):
    total = current = 0
    for word in raw.lower().replace("-", " ").split():
        if word in NUMBER_UNITS:
            current += NUMBER_UNITS[word]
        elif word == "hundred":
            current = max(1, current) * 100
        elif word == "thousand":
            total += max(1, current) * 1000
            current = 0
        else:
            return None
    return total + current


def words_to_digits(text):
    def replace(match):
        if match.group(1).lower() == "one" and re.match(r"\s+of\b", text[match.end() :], re.I):
            return match.group(0)  # "one of" is a set phrase, not the number 1
        parsed = number_words_value(match.group(1))
        return str(parsed) if parsed is not None else match.group(0)

    return NUMBER_RUN.sub(replace, text)


def stem(word):
    word = word.lower()
    for suffix in ("ing", "ed", "es", "s"):
        if len(word) > len(suffix) + 2 and word.endswith(suffix):
            return word[: -len(suffix)]
    return word


def operation_tokens(name):
    operation = name.split("__", 1)[1] if "__" in name else name
    return [x for x in re.split(r"[_.]", operation.lower()) if x]


def matching_actions(text, tools):
    """Registered actions whose every operation word occurs in the text."""
    words = {stem(x) for x in re.findall(r"[A-Za-z0-9]+", text.lower())}
    return sorted(name for name in tools if all(stem(t) in words for t in operation_tokens(name)))
