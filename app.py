"""
Phishing URL Detection Flask API
Serves a pre-trained ML model to classify URLs as phishing or legitimate.
"""

import pickle
import os
import logging
from typing import Dict, Any, Optional
from flask import Flask, request, jsonify
from flask_cors import CORS
from feature_extractor import extract_features, get_feature_names

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

app = Flask(__name__)
CORS(app)  # Enable CORS for Chrome extension

# Global variables for model and feature columns
model = None
feature_columns = None


def load_model(model_path: str = 'models/model.pkl') -> None:
    """
    Load the pre-trained ML model from pickle file.
    
    Args:
        model_path: Path to the pickled model file
    """
    global model, feature_columns
    
    try:
        if not os.path.exists(model_path):
            logger.error(f"Model file not found at {model_path}")
            logger.error("Please export your model from 'ML model.ipynb' to models/model.pkl")
            raise FileNotFoundError(f"Model file not found: {model_path}")
        
        with open(model_path, 'rb') as f:
            model = pickle.load(f)
        
        logger.info(f"Model loaded successfully from {model_path}")
        logger.info(f"Model type: {type(model).__name__}")
        
        # Try to get feature columns from model or use default
        try:
            if hasattr(model, 'feature_names_in_'):
                feature_columns = list(model.feature_names_in_)
                logger.info(f"Using feature names from model: {feature_columns}")
            else:
                feature_columns = get_feature_names()
                logger.info(f"Using default feature names: {feature_columns}")
        except Exception as e:
            logger.warning(f"Could not determine feature names: {e}")
            feature_columns = get_feature_names()
        
    except Exception as e:
        logger.error(f"Failed to load model: {e}")
        raise


def get_risk_level(confidence: float, is_phishing: bool = True) -> str:
    """
    Determine risk level based on confidence score.
    
    Args:
        confidence: Prediction confidence (0-100)
        is_phishing: Whether the URL is predicted as phishing
    
    Returns:
        Risk level string: 'HIGH', 'MEDIUM', or 'LOW'
    """
    if not is_phishing:
        # For legitimate URLs, lower confidence = lower risk
        if confidence >= 80:
            return 'LOW'
        elif confidence >= 60:
            return 'MEDIUM'
        else:
            return 'HIGH'
    else:
        # For phishing URLs, higher confidence = higher risk
        if confidence >= 80:
            return 'HIGH'
        elif confidence >= 60:
            return 'MEDIUM'
        else:
            return 'LOW'


def predict_url(url: str) -> Dict[str, Any]:
    """
    Predict whether a URL is phishing or legitimate.
    
    Args:
        url: The URL to classify
    
    Returns:
        Dictionary with prediction results
    """
    if model is None:
        raise RuntimeError("Model not loaded. Call load_model() first.")
    
    # Extract features
    features = extract_features(url, include_whois=False)
    triggered_features = features.pop('triggered_features', [])
    
    # Prepare feature vector in correct order
    feature_vector = [features.get(col, 0) for col in feature_columns]
    
    # Make prediction
    try:
        # Get prediction and probability
        prediction = model.predict([feature_vector])[0]
        probabilities = model.predict_proba([feature_vector])[0]
        
        # Model classes: -1 = legitimate, 1 = phishing
        is_phishing = prediction == 1
        
        # Probabilities: [prob_for_class_-1, prob_for_class_1]
        # So probabilities[0] = legitimate prob, probabilities[1] = phishing prob
        legitimate_prob = probabilities[0]
        phishing_prob = probabilities[1]
        
        # Calculate confidence as percentage (confidence in the predicted class)
        if is_phishing:
            confidence = round(phishing_prob * 100, 1)
        else:
            confidence = round(legitimate_prob * 100, 1)
        
        risk_level = get_risk_level(confidence, is_phishing)
        
        return {
            'url': url,
            'is_phishing': bool(is_phishing),  # Ensure JSON serializable
            'confidence': confidence,
            'risk_level': risk_level,
            'triggered_features': triggered_features
        }
        
    except Exception as e:
        logger.error(f"Prediction error for URL {url}: {e}")
        raise


@app.route('/health', methods=['GET'])
def health_check():
    """Health check endpoint."""
    return jsonify({
        'status': 'healthy',
        'model_loaded': model is not None,
        'model_type': type(model).__name__ if model else None
    }), 200


@app.route('/predict', methods=['POST'])
def predict():
    """
    Predict whether a URL is phishing.
    
    Expected JSON payload:
        {"url": "https://example.com"}
    
    Returns:
        JSON with prediction results
    """
    try:
        data = request.get_json()
        
        if not data or 'url' not in data:
            return jsonify({
                'error': 'Missing "url" field in request body'
            }), 400
        
        url = data['url'].strip()
        
        if not url:
            return jsonify({
                'error': 'URL cannot be empty'
            }), 400
        
        logger.info(f"Predicting URL: {url}")
        
        result = predict_url(url)
        
        logger.info(f"Prediction result: phishing={result['is_phishing']}, "
                   f"confidence={result['confidence']}%, "
                   f"risk={result['risk_level']}")
        
        return jsonify(result), 200
        
    except RuntimeError as e:
        return jsonify({'error': str(e)}), 500
    except Exception as e:
        logger.error(f"Unexpected error in /predict: {e}")
        return jsonify({'error': 'Internal server error'}), 500


@app.route('/report', methods=['POST'])
def report_false_positive():
    """
    Report a URL as incorrectly classified (false positive).
    
    Expected JSON payload:
        {"url": "https://example.com", "reported_as": "safe"}
    
    Returns:
        Confirmation message
    """
    try:
        data = request.get_json()
        
        if not data or 'url' not in data:
            return jsonify({'error': 'Missing "url" field'}), 400
        
        url = data['url']
        reported_as = data.get('reported_as', 'safe')
        
        logger.info(f"Report received: URL={url}, reported_as={reported_as}")
        
        # In production, save to database or file
        # For now, just log it
        with open('reports.log', 'a') as f:
            f.write(f"{url},{reported_as}\n")
        
        return jsonify({
            'message': 'Report received successfully',
            'url': url
        }), 200
        
    except Exception as e:
        logger.error(f"Error in /report: {e}")
        return jsonify({'error': 'Internal server error'}), 500


if __name__ == '__main__':
    # Load model before starting server
    load_model()
    
    # Run the Flask app
    logger.info("Starting Phishing Detection API on http://localhost:5000")
    # Note: Run this file with Python 3.12: C:\Users\prati\AppData\Local\Microsoft\WindowsApps\python3.12.exe app.py
    app.run(host='0.0.0.0', port=5000, debug=True)
