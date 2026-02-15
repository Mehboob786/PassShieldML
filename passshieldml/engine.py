from __future__ import annotations

import hashlib
import math
import secrets
import string
import re
from dataclasses import dataclass
from urllib import error, request

import numpy as np
from sklearn.linear_model import LogisticRegression


@dataclass
class PasswordReport:
    score: int
    label: str
    ml_probability: float
    entropy_bits: float
    crack_times: dict[str, str]
    contains_personal_info: bool
    is_common_password: bool
    breach_detected: bool
    breach_count: int
    breach_source: str
    breach_events: list[str]
    breach_lookup_error: str | None
    suggestions: list[str]
    features: dict[str, float]


class PasswordStrengthEngine:
    """Hybrid password checker using regex features + simple ML classifier."""

    COMMON_PATTERNS = {
        "sequential": re.compile(r"(?:0123|1234|2345|3456|4567|5678|6789|abcd|qwer|asdf)", re.IGNORECASE),
        "repeated": re.compile(r"(.)\1{2,}"),
        "year": re.compile(r"(?:19\d{2}|20\d{2})"),
    }
    COMMON_PASSWORDS = {
        "password",
        "password123",
        "123456",
        "12345678",
        "qwerty",
        "abc123",
        "letmein",
        "admin",
        "welcome",
        "iloveyou",
    }
    # Curated examples to provide concrete breach context when matched.
    KNOWN_LEAK_EVENTS = {
        "123456": ["RockYou 2009", "Collection #1 2019"],
        "password": ["RockYou 2009", "LinkedIn credential stuffing era"],
        "qwerty": ["RockYou 2009", "Collection #1 2019"],
        "abc123": ["Collection #1 2019"],
        "letmein": ["Collection #1 2019"],
        "admin": ["Botnet default-credential campaigns"],
        "welcome": ["Collection #1 2019"],
    }

    def __init__(self) -> None:
        self.model = LogisticRegression(max_iter=500, random_state=42)
        x_train, y_train = self._build_synthetic_dataset()
        self.model.fit(x_train, y_train)

    @staticmethod
    def _extract_features(password: str) -> dict[str, float]:
        length = len(password)
        lowers = sum(c.islower() for c in password)
        uppers = sum(c.isupper() for c in password)
        digits = sum(c.isdigit() for c in password)
        specials = sum(not c.isalnum() for c in password)
        unique_ratio = len(set(password)) / length if length else 0.0

        return {
            "length": float(length),
            "has_lower": float(lowers > 0),
            "has_upper": float(uppers > 0),
            "has_digit": float(digits > 0),
            "has_special": float(specials > 0),
            "digit_ratio": float(digits / length) if length else 0.0,
            "special_ratio": float(specials / length) if length else 0.0,
            "unique_ratio": float(unique_ratio),
            "looks_sequential": float(bool(PasswordStrengthEngine.COMMON_PATTERNS["sequential"].search(password))),
            "looks_repeated": float(bool(PasswordStrengthEngine.COMMON_PATTERNS["repeated"].search(password))),
            "has_year": float(bool(PasswordStrengthEngine.COMMON_PATTERNS["year"].search(password))),
        }

    @staticmethod
    def _to_vector(features: dict[str, float]) -> list[float]:
        return [
            features["length"],
            features["has_lower"],
            features["has_upper"],
            features["has_digit"],
            features["has_special"],
            features["digit_ratio"],
            features["special_ratio"],
            features["unique_ratio"],
            features["looks_sequential"],
            features["looks_repeated"],
            features["has_year"],
        ]

    @staticmethod
    def _character_pool(password: str) -> int:
        pool = 0
        if any(c.islower() for c in password):
            pool += 26
        if any(c.isupper() for c in password):
            pool += 26
        if any(c.isdigit() for c in password):
            pool += 10
        if any(not c.isalnum() for c in password):
            pool += len(string.punctuation)
        return max(pool, 1)

    @staticmethod
    def _humanize_seconds(seconds: float) -> str:
        if seconds < 1:
            return "< 1 second"
        units = [
            ("year", 60 * 60 * 24 * 365),
            ("day", 60 * 60 * 24),
            ("hour", 60 * 60),
            ("minute", 60),
            ("second", 1),
        ]
        for label, unit_seconds in units:
            if seconds >= unit_seconds:
                value = int(seconds // unit_seconds)
                suffix = "" if value == 1 else "s"
                return f"{value} {label}{suffix}"
        return "< 1 second"

    @staticmethod
    def _entropy_bits(password: str) -> float:
        if not password:
            return 0.0
        pool = PasswordStrengthEngine._character_pool(password)
        return round(len(password) * math.log2(pool), 2)

    def _estimate_crack_times(self, entropy_bits: float) -> dict[str, str]:
        # Guesses per second assumptions for educational estimates only.
        attack_rates = {
            "offline_fast_hash": 1e10,
            "offline_slow_hash": 1e6,
            "online_rate_limited": 10,
        }
        guesses = 2 ** entropy_bits
        return {
            scenario: self._humanize_seconds(guesses / rate)
            for scenario, rate in attack_rates.items()
        }

    @staticmethod
    def _contains_personal_info(password: str, personal_terms: list[str] | None) -> bool:
        if not personal_terms:
            return False
        lowered_password = password.lower()
        for term in personal_terms:
            cleaned = term.strip().lower()
            if cleaned and len(cleaned) >= 3 and cleaned in lowered_password:
                return True
        return False

    @staticmethod
    def _check_breach_local(password: str) -> tuple[bool, int, str, list[str]]:
        pw = password.lower()
        if pw in PasswordStrengthEngine.KNOWN_LEAK_EVENTS:
            events = PasswordStrengthEngine.KNOWN_LEAK_EVENTS[pw]
            # Estimated minimum exposure count for known heavily leaked passwords.
            return True, 1000, "local_breach_dictionary", events
        return False, 0, "local_breach_dictionary", []

    @staticmethod
    def _check_breach_online(password: str, timeout: int = 4) -> tuple[bool, int, str, str | None]:
        sha1 = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
        prefix, suffix = sha1[:5], sha1[5:]
        url = f"https://api.pwnedpasswords.com/range/{prefix}"
        req = request.Request(url, headers={"User-Agent": "PassShieldML/1.0"})
        try:
            with request.urlopen(req, timeout=timeout) as resp:
                payload = resp.read().decode("utf-8", errors="ignore")
        except error.URLError as exc:
            return False, 0, "hibp_pwned_passwords", str(exc.reason)
        except Exception as exc:  # nosec: broad exception to avoid crashing UI on connectivity issues.
            return False, 0, "hibp_pwned_passwords", str(exc)

        for line in payload.splitlines():
            if ":" not in line:
                continue
            returned_suffix, count = line.split(":", maxsplit=1)
            if returned_suffix.strip().upper() == suffix:
                try:
                    hits = int(count.strip())
                except ValueError:
                    hits = 1
                return hits > 0, hits, "hibp_pwned_passwords", None
        return False, 0, "hibp_pwned_passwords", None

    def _build_synthetic_dataset(self) -> tuple[np.ndarray, np.ndarray]:
        weak_samples = [
            "password",
            "123456",
            "qwerty",
            "letmein",
            "admin123",
            "welcome1",
            "abc123",
            "pass2024",
            "aaaaaa",
            "asdf1234",
        ]
        strong_samples = [
            "R@in!Forest#77",
            "L0ng&Unique*Pass9",
            "M0on$Light!Wave88",
            "Cipher!Oak7%River",
            "Violet#7Tundra!91",
            "S3cure&Orbit!Trail",
            "P!xelWind_94@Stone",
            "N3bula%Drift!Key42",
            "Quartz!Harbor7$Mint",
            "Brisk@Canyon#1Lime",
        ]

        x, y = [], []
        for pw in weak_samples:
            x.append(self._to_vector(self._extract_features(pw)))
            y.append(0)

        for pw in strong_samples:
            x.append(self._to_vector(self._extract_features(pw)))
            y.append(1)

        return np.array(x), np.array(y)

    def _score_from_features(
        self,
        password: str,
        features: dict[str, float],
        prob_strong: float,
        contains_personal_info: bool,
        is_common_password: bool,
        breach_detected: bool,
    ) -> int:
        score = 0
        length = int(features["length"])

        if length >= 8:
            score += 20
        if length >= 12:
            score += 15

        score += int(features["has_lower"]) * 10
        score += int(features["has_upper"]) * 10
        score += int(features["has_digit"]) * 10
        score += int(features["has_special"]) * 15

        score += int(features["unique_ratio"] * 10)
        score += int(prob_strong * 10)

        if features["looks_sequential"]:
            score -= 12
        if features["looks_repeated"]:
            score -= 12
        if features["has_year"]:
            score -= 6
        if contains_personal_info:
            score -= 15
        if is_common_password:
            score -= 25
        if breach_detected:
            score -= 30

        return max(0, min(100, score))

    @staticmethod
    def _label(score: int) -> str:
        if score < 35:
            return "Weak"
        if score < 70:
            return "Moderate"
        return "Strong"

    def _suggestions(
        self,
        password: str,
        features: dict[str, float],
        contains_personal_info: bool,
        is_common_password: bool,
        breach_detected: bool,
    ) -> list[str]:
        tips: list[str] = []
        length = int(features["length"])

        if length < 12:
            tips.append("Increase length to at least 12 characters.")
        if not features["has_upper"]:
            tips.append("Add uppercase letters.")
        if not features["has_lower"]:
            tips.append("Add lowercase letters.")
        if not features["has_digit"]:
            tips.append("Include at least one number.")
        if not features["has_special"]:
            tips.append("Use special characters like !, @, #, or %.")
        if features["looks_sequential"]:
            tips.append("Avoid keyboard or numeric sequences (e.g., 1234, qwerty).")
        if features["looks_repeated"]:
            tips.append("Avoid repeating the same character multiple times.")
        if features["has_year"]:
            tips.append("Avoid years and obvious date patterns.")
        if len(set(password)) <= max(4, len(password) // 3):
            tips.append("Use more unique characters to increase unpredictability.")
        if contains_personal_info:
            tips.append("Avoid including personal info (name, email, username, birth year).")
        if is_common_password:
            tips.append("This resembles a common password found in breach dictionaries. Replace it entirely.")
        if breach_detected:
            tips.append("This password appears in leaked datasets. Do not reuse it anywhere.")
            tips.append("If this password is in use, rotate it immediately and enable MFA.")

        if not tips:
            tips.append("Great password. Consider using a password manager to generate unique passwords per site.")

        return tips

    def evaluate(
        self,
        password: str,
        personal_terms: list[str] | None = None,
        enable_online_breach_check: bool = False,
    ) -> PasswordReport:
        features = self._extract_features(password)
        vector = np.array([self._to_vector(features)])
        prob_strong = float(self.model.predict_proba(vector)[0][1])
        contains_personal_info = self._contains_personal_info(password, personal_terms)
        is_common_password = password.lower() in self.COMMON_PASSWORDS
        breach_detected, breach_count, breach_source, breach_events = self._check_breach_local(password)
        breach_lookup_error: str | None = None
        if enable_online_breach_check and password:
            online_detected, online_count, online_source, online_error = self._check_breach_online(password)
            breach_source = online_source
            breach_lookup_error = online_error
            if online_detected:
                breach_detected = True
                breach_count = max(breach_count, online_count)

        entropy_bits = self._entropy_bits(password)
        crack_times = self._estimate_crack_times(entropy_bits)
        score = self._score_from_features(
            password=password,
            features=features,
            prob_strong=prob_strong,
            contains_personal_info=contains_personal_info,
            is_common_password=is_common_password,
            breach_detected=breach_detected,
        )

        return PasswordReport(
            score=score,
            label=self._label(score),
            ml_probability=round(prob_strong, 3),
            entropy_bits=entropy_bits,
            crack_times=crack_times,
            contains_personal_info=contains_personal_info,
            is_common_password=is_common_password,
            breach_detected=breach_detected,
            breach_count=breach_count,
            breach_source=breach_source,
            breach_events=breach_events,
            breach_lookup_error=breach_lookup_error,
            suggestions=self._suggestions(
                password=password,
                features=features,
                contains_personal_info=contains_personal_info,
                is_common_password=is_common_password,
                breach_detected=breach_detected,
            ),
            features=features,
        )

    def evaluate_batch(
        self,
        passwords: list[str],
        personal_terms: list[str] | None = None,
        enable_online_breach_check: bool = False,
    ) -> list[PasswordReport]:
        return [
            self.evaluate(
                password,
                personal_terms=personal_terms,
                enable_online_breach_check=enable_online_breach_check,
            )
            for password in passwords
        ]

    @staticmethod
    def generate_strong_password(length: int = 16) -> str:
        length = max(12, min(length, 64))
        alphabet = string.ascii_letters + string.digits + string.punctuation
        while True:
            candidate = "".join(secrets.choice(alphabet) for _ in range(length))
            if (
                any(c.islower() for c in candidate)
                and any(c.isupper() for c in candidate)
                and any(c.isdigit() for c in candidate)
                and any(not c.isalnum() for c in candidate)
            ):
                return candidate
