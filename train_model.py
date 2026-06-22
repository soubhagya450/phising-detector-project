import pandas as pd
import joblib
import os

from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score
from sklearn.metrics import classification_report

from sklearn.feature_extraction.text import TfidfVectorizer

from sklearn.linear_model import LogisticRegression


# =====================================
# URL CLEANER
# =====================================

def clean_url(url):

    url = str(url).lower().strip()

    url = url.replace("http://", "")
    url = url.replace("https://", "")
    url = url.replace("www.", "")

    return url


# =====================================
# LOAD DATASETS
# =====================================

print("Loading Datasets...")

# -------------------------
# BENIGN DATASET
# -------------------------

benign = pd.read_csv(
    "dataset/top-1m.csv",
    header=None
)

benign.columns = [
    "rank",
    "url"
]

benign = benign[["url"]]

benign["label"] = 0

benign = benign.sample(
    n=50000,
    random_state=42
)

print("Benign URLs:", len(benign))

# -------------------------
# PHISHTANK DATASET
# -------------------------

phish = pd.read_csv(
    "dataset/PhishTank_2026.csv"
)

phish.columns = [
    c.lower()
    for c in phish.columns
]

if "url" not in phish.columns:

    raise Exception(
        "URL column not found in PhishTank dataset"
    )

phish = phish[["url"]]

phish["label"] = 1

phish = phish.sample(
    min(50000, len(phish)),
    random_state=42
)

print("Phishing URLs:", len(phish))

# -------------------------
# MALWARE + DEFACEMENT
# -------------------------

mal = pd.read_csv(
    "dataset/malicious_phish.csv"
)

malware = mal[
    mal["type"] == "malware"
][["url"]]

malware["label"] = 2

malware = malware.sample(
    min(22000, len(malware)),
    random_state=42
)

print("Malware URLs:", len(malware))

defacement = mal[
    mal["type"] == "defacement"
][["url"]]

defacement["label"] = 3

defacement = defacement.sample(
    min(30000, len(defacement)),
    random_state=42
)

print("Defacement URLs:", len(defacement))

# =====================================
# MERGE DATASETS
# =====================================

print("\nMerging datasets...")

df = pd.concat(

    [

        benign,

        phish,

        malware,

        defacement

    ],

    ignore_index=True

)

# =====================================
# CLEAN DATA
# =====================================

df["url"] = df["url"].apply(
    clean_url
)

df = df.drop_duplicates(
    subset=["url"]
)

df = df.dropna()

print("\nDataset Shape:")
print(df.shape)

print("\nClass Distribution:")
print(df["label"].value_counts())

# =====================================
# TF-IDF
# =====================================

print("\nCreating TF-IDF Features...")

vectorizer = TfidfVectorizer(

    analyzer="char",

    ngram_range=(3, 4),

    min_df=3,

    max_features=30000

)

X = vectorizer.fit_transform(
    df["url"]
)

y = df["label"]

print(
    "\nFeature Matrix Shape:",
    X.shape
)

# =====================================
# SPLIT
# =====================================

print("\nSplitting Dataset...")

X_train, X_test, y_train, y_test = train_test_split(

    X,
    y,

    test_size=0.20,

    stratify=y,

    random_state=42

)

print(
    "Train Size:",
    X_train.shape
)

print(
    "Test Size:",
    X_test.shape
)

# =====================================
# LOGISTIC REGRESSION
# =====================================

print("\nTraining Logistic Regression...")

model = LogisticRegression(

    max_iter=2000,

    n_jobs=-1,

    multi_class="multinomial",

    random_state=42

)

model.fit(
    X_train,
    y_train
)

# =====================================
# EVALUATION
# =====================================

print("\nEvaluating Model...")

pred = model.predict(
    X_test
)

acc = accuracy_score(
    y_test,
    pred
)

print(
    "\nAccuracy:",
    round(
        acc * 100,
        2
    ),
    "%"
)

print(
    "\nClassification Report:\n"
)

print(
    classification_report(
        y_test,
        pred
    )
)

# =====================================
# SAVE MODEL
# =====================================

print("\nSaving Model...")

os.makedirs(
    "model",
    exist_ok=True
)

joblib.dump(

    model,

    "model/logistic_multiclass.pkl",

    compress=3

)

joblib.dump(

    vectorizer,

    "model/vectorizer.pkl",

    compress=3

)

print(
    "\nModel Saved Successfully!"
)

# =====================================
# QUICK TEST
# =====================================

labels = {

    0: "Benign",

    1: "Phishing",

    2: "Malware",

    3: "Defacement"
}

test_urls = [

    "google.com",

    "github.com",

    "microsoft.com",

    "openai.com",

    "paypal-login-update.com",

    "secure-bank-account.net",

    "crack-download.ru",

    "hacked-website.xyz"
]

print("\n" + "="*50)
print("QUICK TEST")
print("="*50)

for url in test_urls:

    cleaned_url = clean_url(
        url
    )

    vec = vectorizer.transform(
        [cleaned_url]
    )

    prediction = model.predict(
        vec
    )[0]

    probabilities = model.predict_proba(
        vec
    )[0]

    confidence = max(
        probabilities
    )

    print("\nURL:", url)

    print(
        "Prediction:",
        labels[
            int(prediction)
        ]
    )

    print(
        "Confidence:",
        round(
            confidence * 100,
            2
        ),
        "%"
    )

print("\nTraining Complete!")
