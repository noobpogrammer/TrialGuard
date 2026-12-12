"""BAF (Jesus et al., NeurIPS 2022) inspired signup velocity and device reuse.
All rates are scenario assumptions, not observed fraud frequencies."""

import numpy as np
import joblib
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.neural_network import MLPClassifier

rng = np.random.default_rng(42)
n = 20000
# Simulate returning claimants and independent applicants sharing resources.
repeat = rng.random(n) < 0.24


def sample(new, returning):
    return rng.random(n) < np.where(repeat, returning, new)


browser = sample(0.09, 0.69)
payment = sample(0.06, 0.76)
network = sample(0.55, 0.81)
linked = (browser | payment) & sample(0.65, 0.94)
recent = browser * rng.poisson(np.where(repeat, 2.1, 0.6))
similarity = rng.beta(2 + repeat * 2, 4, n)
X = np.column_stack(
    [
        browser,
        payment,
        network,
        linked,
        recent,
        similarity,
        sample(0.05, 0.32),
        sample(0.69, 0.36),
        sample(0.16, 0.08),
        sample(0.62, 0.74),
    ]
)
model = make_pipeline(
    StandardScaler(),
    MLPClassifier((16, 8), random_state=42, max_iter=300),
)
model.fit(X[:14000], repeat[:14000])
for name, s in [
    ("Validation", slice(14000, 17000)),
    ("Test", slice(17000, None)),
]:
    print(name, model.score(X[s], repeat[s]))
joblib.dump(model, "model.joblib")
