import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import make_pipeline
from xgboost import XGBClassifier

from .synthetic import classification_data, risk_data


class Classifier:
    def __init__(self):
        texts, labels = classification_data()
        self.model = make_pipeline(TfidfVectorizer(stop_words="english"), LogisticRegression(C=10, max_iter=1000))
        self.model.fit(texts, labels)

    def predict(self, text):
        """Return (category, confidence)."""
        probabilities = self.model.predict_proba([text])[0]
        best = int(np.argmax(probabilities))
        return str(self.model.classes_[best]), float(probabilities[best])


class RiskScorer:
    def __init__(self):
        features, labels = risk_data()
        self.model = XGBClassifier(n_estimators=80, max_depth=3, learning_rate=0.1, random_state=7, n_jobs=1)
        self.model.fit(np.array(features), np.array(labels))

    def score(self, finding):
        """Return a risk score from 0 to 100."""
        row = [finding.cvss, int(finding.internet_facing), int(finding.exploit_available), finding.asset_criticality]
        return round(float(self.model.predict_proba(np.array([row]))[0][1]) * 100)
