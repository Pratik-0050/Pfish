"""Test feature extraction for debugging"""
from feature_extractor import extract_features

urls = [
    'https://www.google.com',
    'http://bit.ly/suspicious-link',
    'http://192.168.1.1/login.php'
]

for url in urls:
    print(f"\nURL: {url}")
    features = extract_features(url)
    for key, value in features.items():
        print(f"  {key}: {value}")
