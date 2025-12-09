# train_model.py

import pandas as pd
from nltk.tokenize import RegexpTokenizer
from nltk.stem.snowball import SnowballStemmer
from sklearn.feature_extraction.text import CountVectorizer
from sklearn.model_selection import train_test_split
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import make_pipeline
import pickle

# 1. Load data
df = pd.read_csv("urls.csv")

# 2. Tokenize URLs
tokenizer = RegexpTokenizer(r'[A-Za-z]+')
df['text_tokenized'] = df.URL.map(lambda t: tokenizer.tokenize(t))

# 3. Stem tokens
stemmer = SnowballStemmer("english")
df['text_stemmed'] = df['text_tokenized'].map(lambda l: [stemmer.stem(word) for word in l])

# 4. Join tokens back into a string
df['text_sent'] = df['text_stemmed'].map(lambda l: ' '.join(l))

# 5. Train/test split
X_train, X_test, y_train, y_test = train_test_split(df['text_sent'], df['Label'], test_size=0.2, random_state=42)

# 6. Create pipeline: vectorizer + logistic regression
pipeline = make_pipeline(
    CountVectorizer(tokenizer=RegexpTokenizer(r'[A-Za-z]+').tokenize, stop_words='english'),
    LogisticRegression(max_iter=500)
)

# 7. Train model
pipeline.fit(X_train, y_train)

# 8. Test accuracy
print("Test Accuracy:", pipeline.score(X_test, y_test))

# 9. Save model
with open("phishing.pkl", "wb") as f:
    pickle.dump(pipeline, f)
