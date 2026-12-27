"""Text features used by the detectors."""

import math
from collections import Counter
from itertools import pairwise

# Common two-part public suffixes. For full accuracy use the Public Suffix List.
TWO_PART_SUFFIXES = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au",
    "co.in", "co.jp", "co.nz", "co.za", "com.br", "com.cn", "com.sg",
    "com.lk", "org.lk", "edu.lk", "gov.lk", "ac.lk",
}

# Ordinary words used to learn which letter pairs look "natural".
CORPUS = """
account action address admin amazon analytics apple archive article assets auto
bank board book books box bridge business buy cache camera center central chat
check city class clear client cloud code college commerce common community
company computer connect contact content control country course create credit
daily data delivery design device digital direct discover document domain
download drive easy edge education energy engine enterprise event exchange
express family fashion file finance first flight food forum free friend future
gallery game garden gateway global google green group guide health help home
host hotel house image index info insight instant interactive internet island
job journal kitchen land language learn library life light link list live local
login logistics lounge magazine mail main manage map market master media member
message metric micro mobile modern money monitor motion mountain movie music
national nature network news night north office official online open order
page paper park partner pay people personal phone photo picture place planet
platform play point portal post power premium press price print private product
profile project public quality quick radio reader real record report research
resource review river road school science search secure security send server
service share shop simple site smart social soft software solution source south
space sport standard star static station stock storage store story stream street
student studio style summer support sync system table team tech technology test
ticket time today tool total tour town track trade traffic training travel tree
trust update upload user value video view village virtual vision visit water
weather web website wiki window wonder work world writer yellow young
facebook youtube twitter instagram linkedin netflix spotify github gitlab reddit
wikipedia microsoft windows office outlook mozilla firefox ubuntu debian python
stackoverflow dropbox adobe paypal whatsapp telegram discord zoom slack
""".split()

ALPHABET_SIZE = 37  # a-z, 0-9, hyphen


def _train(words):
    pairs, starts = Counter(), Counter()
    for word in words:
        padded = f"^{word}$"
        for a, b in pairwise(padded):
            pairs[(a, b)] += 1
            starts[a] += 1
    return pairs, starts


_PAIRS, _STARTS = _train(CORPUS)


def bigram_score(text):
    """Average log2 probability of letter pairs. Lower means more random."""
    padded = f"^{text}$"
    total = sum(
        math.log2((_PAIRS[(a, b)] + 0.1) / (_STARTS[a] + 0.1 * ALPHABET_SIZE))
        for a, b in pairwise(padded)
    )
    return total / (len(padded) - 1)


def entropy(text):
    """Shannon entropy in bits per character."""
    if not text:
        return 0.0
    n = len(text)
    return -sum(c / n * math.log2(c / n) for c in Counter(text).values())


def split_domain(name):
    """Split 'a.b.example.co.uk' into ('a.b', 'example.co.uk')."""
    labels = name.rstrip(".").split(".")
    size = 3 if ".".join(labels[-2:]) in TWO_PART_SUFFIXES else 2
    return ".".join(labels[:-size]), ".".join(labels[-size:])


def vowel_ratio(text):
    letters = [c for c in text if c.isalpha()]
    return sum(c in "aeiouy" for c in letters) / len(letters) if letters else 0.0


def digit_ratio(text):
    return sum(c.isdigit() for c in text) / len(text) if text else 0.0
