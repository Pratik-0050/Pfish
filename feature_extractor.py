"""
URL Feature Extractor for Phishing Detection
Extracts various features from URLs to be used by the ML model for classification.

This module extracts the 30 features expected by the trained RandomForestClassifier model,
based on the UCI Phishing Websites Dataset features.
"""

import re
import socket
import tldextract
import whois
from urllib.parse import urlparse
from typing import Dict, List, Any


# Suspicious keywords often found in phishing URLs
SUSPICIOUS_KEYWORDS = ['login', 'verify', 'secure', 'update', 'bank', 'account', 'password', 'signin', 'confirm']

# Suspicious TLDs often used in phishing attacks
SUSPICIOUS_TLDS = ['.xyz', '.tk', '.ml', '.ga', '.cf', '.gq', '.top', '.work', '.click']


def is_ip_address(domain: str) -> bool:
    """Check if the domain is an IP address instead of a hostname."""
    try:
        socket.inet_aton(domain)
        return True
    except socket.error:
        return False


def has_suspicious_keywords(url: str) -> bool:
    """Check if URL contains suspicious keywords."""
    url_lower = url.lower()
    return any(keyword in url_lower for keyword in SUSPICIOUS_KEYWORDS)


def has_suspicious_tld(url: str) -> bool:
    """Check if URL uses suspicious TLDs."""
    url_lower = url.lower()
    return any(url_lower.endswith(tld) or tld in url_lower for tld in SUSPICIOUS_TLDS)


def get_domain_age(domain: str) -> int:
    """
    Get domain age in days using WHOIS lookup.
    Returns -1 if lookup fails or domain not found.
    """
    try:
        w = whois.whois(domain)
        if w.creation_date:
            # Handle case where creation_date might be a list
            creation_date = w.creation_date
            if isinstance(creation_date, list):
                creation_date = creation_date[0]
            from datetime import datetime
            age = (datetime.now() - creation_date).days
            return max(0, age)
    except Exception:
        pass
    return -1


def extract_features(url: str, include_whois: bool = False) -> Dict[str, Any]:
    """
    Extract the 30 features expected by the UCI Phishing Dataset model.
    
    Args:
        url: The URL to analyze
        include_whois: Whether to include WHOIS-based domain age (slower)
    
    Returns:
        Dictionary containing all 30 features in the correct order
    """
    features = {}
    triggered = []
    
    try:
        parsed = urlparse(url)
        extracted = tldextract.extract(url)
        domain = extracted.domain + '.' + extracted.suffix if extracted.suffix else extracted.domain
        url_lower = url.lower()
        
        # 1. having_IP_Address (-1, 0, 1)
        features['having_IP_Address'] = 1 if is_ip_address(extracted.domain) else 0
        if features['having_IP_Address']:
            triggered.append('has_ip')
        
        # 2. URL_Length (based on length categories)
        url_len = len(url)
        if url_len < 54:
            features['URL_Length'] = -1
        elif url_len <= 75:
            features['URL_Length'] = 0
        else:
            features['URL_Length'] = 1
        if url_len > 75:
            triggered.append('long_url')
        
        # 3. Shortining_Service (1 if using shortening service)
        shortening_services = ['bit.ly', 'goo.gl', 'tinyurl.com', 't.co', 'is.gd', 'cli.gs', 'ow.ly']
        features['Shortining_Service'] = 1 if any(s in url_lower for s in shortening_services) else -1
        
        # 4. having_At_Symbol
        features['having_At_Symbol'] = 1 if '@' in url else -1
        if '@' in url:
            triggered.append('has_at_symbol')
        
        # 5. double_slash_redirecting
        features['double_slash_redirecting'] = 1 if '//' in url[url.find('://')+3:] else -1
        
        # 6. Prefix_Suffix (hyphen in domain)
        features['Prefix_Suffix'] = 1 if '-' in extracted.domain else -1
        
        # 7. having_Sub_Domain
        subdomain_count = len([s for s in extracted.subdomain.split('.') if s]) if extracted.subdomain else 0
        if subdomain_count == 0:
            features['having_Sub_Domain'] = -1
        elif subdomain_count <= 2:
            features['having_Sub_Domain'] = 0
        else:
            features['having_Sub_Domain'] = 1
        if subdomain_count > 3:
            triggered.append('many_subdomains')
        
        # 8. SSLfinal_State (simplified: check HTTPS)
        features['SSLfinal_State'] = 1 if parsed.scheme == 'https' else -1
        if parsed.scheme != 'https':
            triggered.append('no_https')
        
        # 9. Domain_registeration_length (using WHOIS if available)
        if include_whois:
            age_days = get_domain_age(domain)
            features['Domain_registeration_length'] = 1 if age_days > 365 else -1
        else:
            features['Domain_registeration_length'] = 0  # Neutral if not checked
        
        # 10. Favicon (assume legitimate: 1)
        features['Favicon'] = 1
        
        # 11. port (non-standard port)
        features['port'] = 1 if parsed.port and parsed.port != 80 and parsed.port != 443 else -1
        
        # 12. HTTPS_token (https in domain part)
        features['HTTPS_token'] = 1 if 'https' in extracted.domain.lower() else -1
        
        # 13-30: Simplified features (would need full webpage analysis)
        # For now, using heuristic approximations
        features['Request_URL'] = -1  # Assume most URLs are safe
        features['URL_of_Anchor'] = -1
        features['Links_in_tags'] = 0
        features['SFH'] = -1
        features['Submitting_to_email'] = -1
        features['Abnormal_URL'] = 1 if has_suspicious_keywords(url) else -1
        if has_suspicious_keywords(url):
            triggered.append('suspicious_keywords')
        features['Redirect'] = -1
        features['on_mouseover'] = -1
        features['RightClick'] = 1  # Assume right-click is allowed
        features['popUpWidnow'] = -1  # Assume no popups
        features['Iframe'] = -1
        features['age_of_domain'] = 1 if include_whois and get_domain_age(domain) > 180 else 0
        features['DNSRecord'] = 1  # Assume DNS records exist
        features['web_traffic'] = 0  # Neutral (would need Alexa ranking)
        features['Page_Rank'] = 0  # Neutral (would need actual PageRank)
        features['Google_Index'] = 1  # Assume indexed
        features['Links_pointing_to_page'] = 0  # Neutral
        features['Statistical_report'] = 0  # Neutral
        
        features['triggered_features'] = triggered
        
    except Exception as e:
        # Return default features on error
        feature_names = get_feature_names()
        features = {name: 0 for name in feature_names}
        features['triggered_features'] = ['error_parsing_url']
    
    return features


def get_feature_names() -> List[str]:
    """Return list of 30 feature names in the order expected by the model."""
    return [
        'having_IP_Address', 'URL_Length', 'Shortining_Service', 'having_At_Symbol',
        'double_slash_redirecting', 'Prefix_Suffix', 'having_Sub_Domain', 'SSLfinal_State',
        'Domain_registeration_length', 'Favicon', 'port', 'HTTPS_token', 'Request_URL',
        'URL_of_Anchor', 'Links_in_tags', 'SFH', 'Submitting_to_email', 'Abnormal_URL',
        'Redirect', 'on_mouseover', 'RightClick', 'popUpWidnow', 'Iframe', 'age_of_domain',
        'DNSRecord', 'web_traffic', 'Page_Rank', 'Google_Index', 'Links_pointing_to_page',
        'Statistical_report'
    ]


if __name__ == '__main__':
    # Test the feature extractor
    test_urls = [
        'https://www.google.com/search?q=test',
        'http://192.168.1.1/login.php',
        'https://verify-account.xyz/update-password'
    ]
    
    for url in test_urls:
        print(f"\nURL: {url}")
        features = extract_features(url)
        for key, value in features.items():
            print(f"  {key}: {value}")
