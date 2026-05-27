# Phishing URL Detection System

A complete machine learning-based phishing URL detection system with a Chrome browser extension.

## Features

- **Flask REST API** serving a pre-trained ML model
- **Real-time URL checking** via Chrome Extension (Manifest V3)
- **Feature extraction** from URLs (15+ features)
- **Dark-themed popup UI** with risk meter and confidence score
- **Automatic badge updates** (🔴 High / 🟡 Medium / 🟢 Safe)
- **False positive reporting** ("Report as Safe" button)
- **WHOIS integration** for domain age checking (optional)

## Project Structure

```
Phish/
├── app.py                    # Flask API server
├── feature_extractor.py      # URL feature extraction module
├── export_model.py           # Script to export model from notebook
├── requirements.txt          # Python dependencies
├── models/
│   └── model.pkl           # Your trained ML model (export from notebook)
└── chrome_extension/
    ├── manifest.json        # Chrome extension config (Manifest V3)
    ├── background.js        # Tab listener & API communication
    ├── popup.html           # Extension popup UI
    ├── popup.js             # Popup logic
    ├── styles.css           # Dark theme styling
    ├── rules.json           # DeclarativeNetRequest rules
    └── icons/               # Extension icons (create these)
```

## Setup Instructions

### 1. Export Your Trained Model

Your model is in `C:\Users\prati\Downloads\ML model.ipynb`. Export it:

1. Open the notebook in Jupyter or VSCode
2. Add this cell at the end (replace `model` with your actual variable name):
   ```python
   import pickle
   with open('model.pkl', 'wb') as f:
       pickle.dump(model, f)  # Change 'model' to your variable name
   print("Model exported!")
   ```
3. Run the cell - `model.pkl` will be created
4. Move `model.pkl` to `models/model.pkl` in this project

Or run the helper script:
```bash
python export_model.py
```

### 2. Install Python Dependencies

```bash
pip install -r requirements.txt
```

### 3. Start the Flask API

```bash
python app.py
```

The API will run at `http://localhost:5000`

Test it:
```bash
curl http://localhost:5000/health
curl -X POST http://localhost:5000/predict -H "Content-Type: application/json" -d "{\"url\":\"https://example.com\"}"
```

### 4. Load Chrome Extension

1. Open Chrome and go to `chrome://extensions/`
2. Enable "Developer mode" (top right)
3. Click "Load unpacked"
4. Select the `chrome_extension` folder
5. The extension icon should appear in your toolbar

### 5. Create Extension Icons (Optional)

Create these icon files in `chrome_extension/icons/`:
- `icon16.png` (16x16)
- `icon48.png` (48x48)
- `icon128.png` (128x128)

Or use any PNG icons of your choice.

## API Endpoints

### GET /health
Check API status
```json
{
  "status": "healthy",
  "model_loaded": true,
  "model_type": "RandomForestClassifier"
}
```

### POST /predict
Classify a URL
```json
// Request
{"url": "https://example.com"}

// Response
{
  "url": "https://example.com",
  "is_phishing": false,
  "confidence": 92.5,
  "risk_level": "LOW",
  "triggered_features": ["has_https", "no_suspicious_keywords"]
}
```

### POST /report
Report a false positive
```json
// Request
{"url": "https://example.com", "reported_as": "safe"}

// Response
{"message": "Report received successfully", "url": "..."}
```

## URL Features Extracted

- URL length
- Count of dots, hyphens, underscores, slashes
- Presence of IP address instead of domain
- Has @ symbol
- HTTPS or HTTP
- Number of subdomains
- Presence of suspicious keywords (login, verify, secure, update, bank)
- Domain age (via WHOIS, optional)
- Count of digits in URL
- Suspicious TLDs (.xyz, .tk, .ml, .ga, etc.)

## Chrome Extension Features

- **Auto-check**: Every visited URL is checked automatically
- **Badge indicator**: 🔴 High / 🟡 Medium / 🟢 Safe
- **Popup UI**: Shows risk level, confidence, triggered features
- **Report button**: Report false positives to improve the system
- **Dark theme**: Professional dark-themed UI

## Troubleshooting

**Model not loading?**
- Ensure `model.pkl` is in the `models/` folder
- Check that your model variable name matches in the export script
- Run `python export_model.py` to verify

**Chrome extension not working?**
- Check that Flask API is running on `http://localhost:5000`
- Open Chrome DevTools for the extension (Inspect popup/background page)
- Check browser console for errors

**CORS errors?**
- The API includes Flask-CORS, but ensure you're accessing from `localhost`

## Next Steps

1. Export your model from the notebook
2. Install dependencies and start the API
3. Load the Chrome extension
4. Test with known phishing and legitimate URLs
5. Adjust the risk thresholds in `app.py` if needed

## License

MIT License

## Author

Built with GitHub Copilot - Expert AI Programming Assistant
