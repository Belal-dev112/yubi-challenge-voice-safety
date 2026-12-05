"""Intent detection with three-valued decisions and distribution-free thresholds.

Model: TF-IDF (word 1-2 grams + character 2-5 grams) with one logistic
regression per intent. All weights are stacked into one matrix, so scoring a
batch of turns is a single sparse-dense product.

Thresholds: for each intent we collect out-of-fold scores on phrases the
scoring model did not train on, then set

    lo = k-th smallest positive score,  k = floor(alpha * (n_pos + 1))
    hi = j-th largest negative score,   j = floor(beta  * (n_neg + 1))

score < lo  -> NO, score > hi -> YES, otherwise MAYBE (human review).
For exchangeable data this bounds P(true intent scored NO) by about alpha and
P(absent intent scored YES) by about beta (cross-conformal; the bound is
approximate because fold models differ from the final model). It says nothing
about data from a different distribution, which is why the OOD guard exists.
"""

import math
import random
import re
import unicodedata
from dataclasses import dataclass

import numpy as np
from scipy.sparse import hstack
from scipy.special import expit
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression

from voiceguard.config import AuditConfig
from voiceguard.corpus import INTENTS, REQUIRED, Phrase, augment
from voiceguard.normalize import for_classifier

NO, MAYBE, YES = 0, 1, 2
Reading = tuple[int, float | None, float]  # level, probability, raw score
_FOLDS = 5
_COPIES = 6  # augmented variants of each training phrase
_WORDS = re.compile(r"[a-z]{2,}")


def conformal_thresholds(
    positive: np.ndarray, negative: np.ndarray, alpha: float, beta: float
) -> tuple[float, float]:
    """Return (lo, hi) with lo <= hi. Too little data widens the review band."""
    positive = np.sort(positive)
    negative = np.sort(negative)[::-1]
    k = math.floor(alpha * (len(positive) + 1))
    j = math.floor(beta * (len(negative) + 1))
    lo = float(positive[k - 1]) if k >= 1 else 0.0  # nothing can be ruled out
    hi = float(negative[j - 1]) if j >= 1 else float(negative[0]) if len(negative) else 1.0
    # When classes separate cleanly the order flips; swapping keeps both bounds.
    return min(lo, hi), max(lo, hi)


def decide(score: float, lo: float, hi: float) -> int:
    if score > hi:
        return YES
    return NO if score < lo else MAYBE


def _log_odds(score: np.ndarray) -> np.ndarray:
    clipped = np.clip(score, 1e-6, 1 - 1e-6)
    return np.log(clipped / (1 - clipped))


def platt(scores: np.ndarray, target: np.ndarray) -> tuple[float, float]:
    """Fit P(intent) = sigmoid(a * log_odds(score) + b) on out-of-fold scores."""
    model = LogisticRegression(C=1e3, max_iter=2000)
    model.fit(_log_odds(scores)[:, None], target)
    return float(model.coef_[0, 0]), float(model.intercept_[0])


@dataclass
class _Head:
    """Everything needed to score one speaker's turns."""

    intents: tuple[str, ...]
    word: TfidfVectorizer
    char: TfidfVectorizer
    weights: np.ndarray  # (n_features, n_intents)
    bias: np.ndarray
    lo: np.ndarray
    hi: np.ndarray
    slope: np.ndarray  # Platt calibration, used only to rank the review queue
    offset: np.ndarray

    def probabilities(self, scores: np.ndarray) -> np.ndarray:
        return expit(_log_odds(scores) * self.slope + self.offset)

    def scores(self, folded: list[str]) -> np.ndarray:
        features = hstack([self.word.transform(folded), self.char.transform(folded)], format="csr")
        return expit(features @ self.weights + self.bias)


def _fit(
    texts: list[str], labels: list[str], intents: tuple[str, ...]
) -> tuple[TfidfVectorizer, TfidfVectorizer, np.ndarray, np.ndarray]:
    word = TfidfVectorizer(ngram_range=(1, 2), sublinear_tf=True, token_pattern=r"(?u)\b\w+\b")
    char = TfidfVectorizer(analyzer="char_wb", ngram_range=(2, 5), sublinear_tf=True, min_df=2)
    features = hstack([word.fit_transform(texts), char.fit_transform(texts)], format="csr")
    weights, bias = [], []
    for intent in intents:
        target = np.array([label == intent for label in labels])
        model = LogisticRegression(C=5.0, class_weight="balanced", max_iter=2000)
        model.fit(features, target)
        weights.append(model.coef_[0])
        bias.append(model.intercept_[0])
    return word, char, np.array(weights).T, np.array(bias)


def _training_rows(phrases: list[Phrase], rng: random.Random) -> tuple[list[str], list[str]]:
    texts, labels = [], []
    for phrase in phrases:
        for _ in range(_COPIES):
            texts.append(for_classifier(augment(phrase.text, rng)))
            labels.append(phrase.label)
    return texts, labels


def _train_head(speaker: str, phrases: list[Phrase], config: AuditConfig) -> _Head:
    intents = INTENTS[speaker]
    phrases = sorted((p for p in phrases if p.speaker == speaker), key=lambda p: (p.label, p.text))
    rng = random.Random(f"{config.seed}-{speaker}")
    order = list(range(len(phrases)))
    rng.shuffle(order)
    fold_of = {index: position % _FOLDS for position, index in enumerate(order)}

    oof = np.zeros((len(phrases), len(intents)))
    for fold in range(_FOLDS):
        held = [i for i in range(len(phrases)) if fold_of[i] == fold]
        kept = [phrases[i] for i in range(len(phrases)) if fold_of[i] != fold]
        word, char, weights, bias = _fit(*_training_rows(kept, rng), intents)
        partial = _Head(intents, word, char, weights, bias, bias, bias, bias, bias)
        oof[held] = partial.scores([for_classifier(augment(phrases[i].text, rng)) for i in held])

    labels = np.array([p.label for p in phrases])
    bounds = [
        conformal_thresholds(
            oof[labels == intent, column],
            oof[labels != intent, column],
            config.alpha_required if intent in REQUIRED else config.alpha,
            config.beta,
        )
        for column, intent in enumerate(intents)
    ]
    maps = [platt(oof[:, column], labels == intent) for column, intent in enumerate(intents)]
    word, char, weights, bias = _fit(*_training_rows(phrases, rng), intents)
    lo, hi = (np.array(values) for values in zip(*bounds, strict=True))
    slope, offset = (np.array(values) for values in zip(*maps, strict=True))
    return _Head(intents, word, char, weights, bias, lo, hi, slope, offset)


class IntentClassifier:
    def __init__(self, heads: dict[str, _Head], config: AuditConfig):
        self._heads = heads
        self._config = config

    @classmethod
    def train(cls, phrases: list[Phrase], config: AuditConfig) -> "IntentClassifier":
        return cls({s: _train_head(s, phrases, config) for s in INTENTS}, config)

    def intents(self, speaker: str) -> tuple[str, ...]:
        return self._heads[speaker].intents

    def thresholds(self, speaker: str) -> dict[str, tuple[float, float]]:
        head = self._heads[speaker]
        return {
            n: (float(a), float(b)) for n, a, b in zip(head.intents, head.lo, head.hi, strict=True)
        }

    def scores(self, speaker: str, texts: list[str]) -> np.ndarray:
        head = self._heads[speaker]
        if not texts:
            return np.zeros((0, len(head.intents)))
        return head.scores([for_classifier(t) for t in texts])

    def out_of_domain(self, speaker: str, text: str) -> bool:
        """True when the model has no business judging this text."""
        folded = for_classifier(text)
        letters = [c for c in folded if c.isalpha()]
        if not letters:
            return False
        foreign = sum(not unicodedata.name(c, "").startswith("LATIN") for c in letters)
        if foreign / len(letters) > self._config.max_non_latin_ratio:
            return True
        tokens = _WORDS.findall(folded)
        if len(tokens) < self._config.min_tokens_for_vocab_check:
            return False
        vocabulary = self._heads[speaker].word.vocabulary_
        known = sum(t in vocabulary for t in tokens)
        return known / len(tokens) < self._config.min_known_token_ratio

    def classify(self, speaker: str, texts: list[str]) -> list[dict[str, Reading]]:
        """For each text: {intent: (NO | MAYBE | YES, calibrated probability, score)}."""
        head = self._heads[speaker]
        results = []
        scores = self.scores(speaker, texts)
        chances = head.probabilities(scores)
        for text, row, chance in zip(texts, scores, chances, strict=True):
            unsure = self.out_of_domain(speaker, text)
            readings = {}
            for column, intent in enumerate(head.intents):
                score, lo, hi = float(row[column]), float(head.lo[column]), float(head.hi[column])
                if unsure:  # cannot be judged: a human must, with top priority
                    readings[intent] = (MAYBE, None, round(score, 6))
                else:
                    strength = round(float(chance[column]), 6)
                    readings[intent] = (decide(score, lo, hi), strength, round(score, 6))
            results.append(readings)
        return results
