from flask import Flask, request, render_template, jsonify
from rules import rule_classify  # your heuristics
import pickle

app = Flask(__name__, template_folder='.')

# --- Load ML model ---
ML_MODEL_PATH = "phishing.pkl"
ml_model = None
try:
    with open(ML_MODEL_PATH, "rb") as f:
        ml_model = pickle.load(f)
        print("ML model loaded successfully.")
except FileNotFoundError:
    print("ML model not found. Only heuristics will be used.")

# --- Convert ML output into human-readable confirmation ---
def ml_confirm(url, ml_model):
    """Summarize ML prediction as a plain English confirmation of risk."""
    try:
        ml_pred = ml_model.predict([url])[0]  # 'good' or 'bad'
        ml_proba = None
        if hasattr(ml_model, "predict_proba"):
            ml_proba = ml_model.predict_proba([url])[0].tolist()
        friendly = "Safe" if ml_pred == "good" else "Phishing"
        confidence = ml_proba[1]*100 if ml_pred == "bad" else ml_proba[0]*100 if ml_proba else None

        if confidence:
            return f"ML model also predicts this URL is {friendly} with {confidence:.0f}% confidence, confirming the heuristic analysis."
        else:
            return f"ML model predicts this URL is {friendly}, confirming the heuristic analysis."
    except Exception:
        return "ML model could not provide a confirmation."

# --- Combined classifier ---
def combined_classify(url: str) -> dict:
    heuristic = rule_classify(url)
    features = heuristic["features"]
    explanation = heuristic.get("explanation", []).copy()

    # Add ML confirmation in plain English
    ml_note = ""
    if ml_model:
        ml_note = ml_confirm(url, ml_model)
        explanation.append(ml_note)

    # Combine overall classification
    overall = heuristic["classification"]
    ml_pred = ml_model.predict([url])[0] if ml_model else None
    if overall == "Safe" and ml_pred == "bad":
        overall = "Suspicious"
        explanation.append("Heuristics safe but ML flagged as phishing → Suspicious.")
    if overall == "Suspicious" and ml_pred == "bad":
        overall = "High Risk"
        explanation.append("Both heuristics and ML indicate high risk → High Risk.")

    return {
        "prediction": overall,
        "explanation": explanation,
        "features": features,
        "ml_prediction": ml_pred
    }

# --- Routes ---
@app.route("/", methods=["GET"])
def index():
    return render_template("index.html")

@app.route("/classify", methods=["POST"])
def classify_form():
    url = request.form.get("url", "").strip()
    if not url:
        return render_template(
            "index.html",
            url=url,
            prediction="Invalid URL",
            explanation=["Please enter a valid URL."],
            features={}
        )

    result = combined_classify(url)
    return render_template(
        "index.html",
        url=url,
        prediction=result["prediction"],
        explanation=result["explanation"],
        features=result["features"]
    )

@app.route("/api/classify", methods=["POST"])
def classify_api():
    data = request.get_json() or {}
    url = data.get("url", "").strip()
    if not url:
        return jsonify({
            "url": url,
            "prediction": "Invalid URL",
            "explanation": ["Please provide a valid URL."],
            "features": {}
        })

    result = combined_classify(url)
    return jsonify({
        "url": url,
        "prediction": result["prediction"],
        "explanation": result["explanation"],
        "features": result["features"]
    })

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=True)
