"""
AI Phishing Detector - Web Application
Flask web app for detecting phishing URLs
"""

from flask import Flask, request, jsonify, render_template_string
from pathlib import Path
import model

app = Flask(__name__)
detector = None

# HTML Template for the web interface
HTML_TEMPLATE = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>AI Phishing Detector</title>
    <style>
        * { box-sizing: border-box; }
        body { font-family: Arial, sans-serif; background: #eef2ff; margin: 0; padding: 32px; }
        .card { max-width: 700px; margin: auto; background: white; border-radius: 12px; box-shadow: 0 8px 30px #0002; overflow: hidden; }
        h1 { margin: 0; padding: 24px; background: #4f46e5; color: white; }
        form { padding: 24px; display: flex; gap: 12px; }
        input { flex: 1; padding: 12px; font-size: 16px; }
        button { padding: 12px 18px; background: #4f46e5; color: white; border: 0; cursor: pointer; }
        #result { padding: 0 24px 24px; }
        .safe { color: #15803d; } .danger { color: #b91c1c; }
    </style>
</head>
<body>
    <div class="card">
        <h1>AI Phishing Detector</h1>
        <form id="detector-form">
            <input id="url" name="url" type="text" placeholder="https://example.com" required>
            <button type="submit">Analyze</button>
        </form>
        <div id="result"></div>
    </div>
    <script>
        document.getElementById('detector-form').addEventListener('submit', async (event) => {
            event.preventDefault();
            const url = document.getElementById('url').value;
            const response = await fetch('/api/predict', {
                method: 'POST',
                headers: {'Content-Type': 'application/json'},
                body: JSON.stringify({url})
            });
            const data = await response.json();
            const result = document.getElementById('result');
            if (!response.ok) {
                result.innerHTML = `<strong class="danger">${data.error}</strong>`;
                return;
            }
            result.innerHTML = `<strong class="${data.is_phishing ? 'danger' : 'safe'}">${data.is_phishing ? 'Likely phishing' : 'Likely legitimate'} (${(data.confidence * 100).toFixed(2)}% confidence)</strong><br>Risk level: ${data.risk_level}`;
        });
    </script>
</body>
</html>
"""


def initialize_detector():
    global detector
    model_path = Path(__file__).with_name('phishing_model.pkl')
    if model_path.exists():
        detector = model.PhishingDetectorModel.load_model(str(model_path))
    else:
        urls, labels = model.create_sample_dataset()
        detector = model.PhishingDetectorModel()
        detector.prepare_features(urls)
        detector.train(detector.prepare_features(urls), labels)
        detector.save_model(str(model_path))


@app.route('/')
def index():
    return render_template_string(HTML_TEMPLATE)


@app.route('/api/predict', methods=['POST'])
def predict():
    payload = request.get_json(silent=True) or {}
    url = str(payload.get('url', '')).strip()
    if not url:
        return jsonify({'error': 'URL is required'}), 400
    if detector is None:
        initialize_detector()
    return jsonify(detector.predict(url))


@app.route('/health')
def health():
    return jsonify({'status': 'ok', 'model_ready': detector is not None})


initialize_detector()


if __name__ == '__main__':
    app.run(host='127.0.0.1', port=5000, debug=False)
