"""Synthetic training data. The labels come from simple rules plus noise."""
import random

CATEGORIES = {
    "patching": ["outdated package version missing security update", "operating system kernel missing patch",
                 "library with known remote code execution needs upgrade"],
    "configuration": ["weak TLS protocol enabled on server", "default credentials left on admin console",
                      "directory listing enabled in web server"],
    "application": ["SQL injection in web application parameter", "cross-site scripting in login page",
                    "insecure deserialization in application endpoint"],
}


def classification_data(copies=12, seed=7):
    rng = random.Random(seed)
    hosts = ["web", "database", "batch", "gateway", "internal"]
    rows = [(f"{text} on {rng.choice(hosts)} host", label)
            for label, texts in CATEGORIES.items() for text in texts for _ in range(copies)]
    rng.shuffle(rows)
    return [r[0] for r in rows], [r[1] for r in rows]


def risk_data(n=2000, seed=7):
    """Features: [cvss, internet_facing, exploit_available, asset_criticality]."""
    rng = random.Random(seed)
    features, labels = [], []
    for _ in range(n):
        row = [round(rng.uniform(0, 10), 1), rng.randint(0, 1), rng.randint(0, 1), rng.randint(1, 5)]
        signal = row[0] / 10 + 0.35 * row[1] + 0.45 * row[2] + 0.1 * row[3] + rng.gauss(0, 0.1)
        features.append(row)
        labels.append(int(signal > 1.3))
    return features, labels
