from flask import Flask, request, jsonify
from flask_cors import CORS
from utils.url_analyzer import analyze_url
from utils.content_analyzer import analyze_content
from utils.threat_checker import check_threat_feeds
import traceback

app = Flask(__name__)
CORS(app)

@app.route("/")
def index():
    return jsonify({"status": "PhishGuard API running", "version": "1.0.0"})

@app.route("/api/analyze", methods=["POST"])
def analyze():
    data = request.get_json()
    url = data.get("url", "").strip()

    if not url:
        return jsonify({"error": "URL is required"}), 400

    try:
        url_result   = analyze_url(url)
        content_result = analyze_content(url)
        threat_result  = check_threat_feeds(url)

        risk_score = round(
            url_result["score"] * 0.4 +
            content_result["score"] * 0.3 +
            threat_result["score"] * 0.3,
            2
        )

        if risk_score >= 0.7:
            verdict = "phishing"
        elif risk_score >= 0.4:
            verdict = "suspicious"
        else:
            verdict = "safe"

        return jsonify({
            "url": url,
            "verdict": verdict,
            "risk_score": risk_score,
            "layers": {
                "url_analysis":     url_result,
                "content_analysis": content_result,
                "threat_feeds":     threat_result,
            }
        })

    except Exception as e:
        traceback.print_exc()
        return jsonify({"error": str(e)}), 500


@app.route("/api/history", methods=["GET"])
def history():
    # Placeholder — wire up a DB (SQLite/Postgres) here
    return jsonify({"history": []})


if __name__ == "__main__":
    app.run(debug=True, port=5000)