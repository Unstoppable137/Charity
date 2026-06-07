import os
import json
# pyrefly: ignore [missing-import]
from flask import Flask, render_template, request, jsonify
# pyrefly: ignore [missing-import]
import joblib
from urllib.parse import urlparse
# pyrefly: ignore [missing-import]
import tldextract

# Import custom feature extractor
from feature_extractor import extract_features, clean_url, FEATURE_NAMES

app = Flask(__name__)

# Paths
MODEL_PATH = "phishing_detector.pkl"
META_PATH = "model_meta.json"

# Global model and metadata variables
model = None
model_meta = None

def load_model():
    global model, model_meta
    if os.path.exists(MODEL_PATH) and os.path.exists(META_PATH):
        try:
            model = joblib.load(MODEL_PATH)
            with open(META_PATH, 'r') as f:
                model_meta = json.load(f)
            print("Model and metadata loaded successfully!")
            return True
        except Exception as e:
            print(f"Error loading model: {e}")
            return False
    else:
        print("Model file or metadata file not found. System running in rule-based fallback mode.")
        return False

# Attempt to load model initially
model_loaded = load_model()

@app.route('/')
def index():
    # Reload model if it wasn't loaded before (e.g., if it was trained after flask started)
    global model_loaded
    if not model_loaded:
        model_loaded = load_model()
        
    return render_template('index.html', model_loaded=model_loaded, model_meta=model_meta)

@app.route('/api/analyze', methods=['POST'])
def analyze():
    global model_loaded, model
    
    # Reload model if not loaded
    if not model_loaded:
        model_loaded = load_model()
        
    data = request.get_json() or {}
    url_input = data.get('url', '').strip()
    
    if not url_input:
        return jsonify({'error': 'No URL provided'}), 400
        
    # Standard cleaning
    url_cleaned = clean_url(url_input)
    
    # Extract features
    features = extract_features(url_cleaned)
    
    # Feature dictionary for response feature details
    # Order matches FEATURE_NAMES
    feature_values = dict(zip(FEATURE_NAMES, features))
    
    # Analyze and create detailed explanations
    explanations = {}
    
    # 1. URL Length
    length_val = feature_values['url_length']
    if length_val > 75:
        explanations['url_length'] = {
            'value': length_val,
            'status': 'danger',
            'desc': f'URL is very long ({length_val} chars). Phishing sites often use long URLs to hide suspicious domains.'
        }
    elif length_val > 54:
        explanations['url_length'] = {
            'value': length_val,
            'status': 'warning',
            'desc': f'URL is moderately long ({length_val} chars).'
        }
    else:
        explanations['url_length'] = {
            'value': length_val,
            'status': 'success',
            'desc': f'URL length ({length_val} chars) is within normal range.'
        }
        
    # 2. Hostname Length
    host_len_val = feature_values['hostname_length']
    if host_len_val > 25:
        explanations['hostname_length'] = {
            'value': host_len_val,
            'status': 'warning',
            'desc': f'Hostname is relatively long ({host_len_val} chars).'
        }
    else:
        explanations['hostname_length'] = {
            'value': host_len_val,
            'status': 'success',
            'desc': f'Hostname length ({host_len_val} chars) is safe.'
        }
        
    # 3. IP Address
    ip_val = feature_values['ip_address']
    if ip_val == 1:
        explanations['ip_address'] = {
            'value': 'Yes',
            'status': 'danger',
            'desc': 'URL uses an IP address instead of a domain name. This is a common tactic to bypass security filters.'
        }
    else:
        explanations['ip_address'] = {
            'value': 'No',
            'status': 'success',
            'desc': 'URL uses a domain name (not a raw IP address).'
        }
        
    # 4. Dots count
    dots_val = feature_values['num_dots']
    if dots_val > 4:
        explanations['num_dots'] = {
            'value': dots_val,
            'status': 'danger',
            'desc': f'High number of dots ({dots_val}). Phishing URLs often use multiple subdomains to mimic legitimate sites.'
        }
    elif dots_val > 2:
        explanations['num_dots'] = {
            'value': dots_val,
            'status': 'warning',
            'desc': f'Moderate number of dots ({dots_val}).'
        }
    else:
        explanations['num_dots'] = {
            'value': dots_val,
            'status': 'success',
            'desc': f'Number of dots ({dots_val}) is normal.'
        }
        
    # 5. Hyphens
    hyphens_val = feature_values['num_hyphens']
    if hyphens_val > 2:
        explanations['num_hyphens'] = {
            'value': hyphens_val,
            'status': 'warning',
            'desc': f'Multiple hyphens detected ({hyphens_val}). Attackers often combine brand names with hyphens (e.g., paypal-secure-login).'
        }
    else:
        explanations['num_hyphens'] = {
            'value': hyphens_val,
            'status': 'success',
            'desc': 'Number of hyphens is normal.'
        }
        
    # 6. '@' Symbol
    at_val = feature_values['num_at']
    if at_val > 0:
        explanations['num_at'] = {
            'value': at_val,
            'status': 'danger',
            'desc': 'The "@" symbol is present. Browsers ignore everything before the "@", letting attackers hide the malicious destination domain.'
        }
    else:
        explanations['num_at'] = {
            'value': 0,
            'status': 'success',
            'desc': 'No "@" symbol detected.'
        }
        
    # 7. Slashes count
    slashes_val = feature_values['num_slashes']
    if slashes_val > 5:
        explanations['num_slashes'] = {
            'value': slashes_val,
            'status': 'warning',
            'desc': f'Deep path depth ({slashes_val} slashes), indicating a deeply nested subfolder hierarchy.'
        }
    else:
        explanations['num_slashes'] = {
            'value': slashes_val,
            'status': 'success',
            'desc': f'Path depth is normal ({slashes_val} slashes).'
        }
        
    # 8. Subdomains
    sub_val = feature_values['num_subdomains']
    if sub_val > 2:
        explanations['num_subdomains'] = {
            'value': sub_val,
            'status': 'danger',
            'desc': f'Multiple subdomains detected ({sub_val}). Often used to impersonate structural subdomains of trust (e.g. login.paypal.com.scam.net).'
        }
    elif sub_val > 1:
        explanations['num_subdomains'] = {
            'value': sub_val,
            'status': 'warning',
            'desc': f'Subdomain count: {sub_val}.'
        }
    else:
        explanations['num_subdomains'] = {
            'value': sub_val,
            'status': 'success',
            'desc': 'Subdomain hierarchy is standard.'
        }
        
    # 9. HTTP in Path
    http_val = feature_values['has_http_in_path']
    if http_val == 1:
        explanations['has_http_in_path'] = {
            'value': 'Yes',
            'status': 'danger',
            'desc': 'Suspicious "http/https" token inside the URL path or subdomain. This is commonly used in redirection links.'
        }
    else:
        explanations['has_http_in_path'] = {
            'value': 'No',
            'status': 'success',
            'desc': 'No HTTP tokens in path or subdomain.'
        }
        
    # 10. URL Shortened
    short_val = feature_values['is_shortened']
    if short_val == 1:
        explanations['is_shortened'] = {
            'value': 'Yes',
            'status': 'warning',
            'desc': 'URL uses a shortening service (e.g., bit.ly). While legitimate, shorteners are frequently used in phishing attacks to conceal the true domain.'
        }
    else:
        explanations['is_shortened'] = {
            'value': 'No',
            'status': 'success',
            'desc': 'URL is not from a known shortening service.'
        }
        
    # 11. Digit Ratio
    digit_val = feature_values['digit_ratio']
    if digit_val > 0.25:
        explanations['digit_ratio'] = {
            'value': f'{digit_val:.1%}',
            'status': 'warning',
            'desc': f'High ratio of digits in URL ({digit_val:.1%}). Suspicious domains often contain random digits.'
        }
    else:
        explanations['digit_ratio'] = {
            'value': f'{digit_val:.1%}',
            'status': 'success',
            'desc': f'Digit ratio ({digit_val:.1%}) is standard.'
        }
        
    # 12. Special Characters
    spec_val = feature_values['special_char_count']
    if spec_val > 4:
        explanations['special_char_count'] = {
            'value': spec_val,
            'status': 'warning',
            'desc': f'Elevated count of special characters ({spec_val}).'
        }
    else:
        explanations['special_char_count'] = {
            'value': spec_val,
            'status': 'success',
            'desc': 'Special character count is normal.'
        }

    # TRUSTED DOMAINS Whitelist for Hybrid Expert Engine
    TRUSTED_DOMAINS = {
        'google.com', 'gmail.com', 'youtube.com', 'facebook.com', 'wikipedia.org',
        'yahoo.com', 'amazon.com', 'twitter.com', 'live.com', 'instagram.com',
        'linkedin.com', 'reddit.com', 'netflix.com', 'github.com', 'microsoft.com',
        'apple.com', 'office.com', 'zoom.us', 'pinterest.com', 'tumblr.com',
        'wordpress.com', 'blogspot.com', 'adobe.com', 'spotify.com', 'dropbox.com',
        'stackoverflow.com', 'medium.com', 'imdb.com', 'nytimes.com', 'bbc.co.uk',
        'wikipedia.com', 'bing.com', 'duckduckgo.com', 'github.io', 'gitlab.com',
        'bitbucket.org', 'cloudflare.com', 'whatsapp.com', 'telegram.org'
    }

    try:
        parsed = urlparse(url_cleaned)
        ext = tldextract.extract(url_cleaned)
        domain_name = f"{ext.domain}.{ext.suffix}".lower()
    except Exception:
        domain_name = ""

    # Check Whitelist
    is_trusted = False
    if domain_name in TRUSTED_DOMAINS:
        # Exclude hosting platforms from full whitelist bypass if they have a custom subdomain or path
        if domain_name in {'github.io', 'blogspot.com', 'wordpress.com', 'firebaseapp.com'}:
            if not ext.subdomain or ext.subdomain == 'www':
                is_trusted = True
        else:
            is_trusted = True

    if is_trusted:
        return jsonify({
            'url': url_input,
            'cleaned_url': url_cleaned,
            'result': 'Safe',
            'confidence': 99.9,
            'features': explanations,
            'ml_mode': model_loaded
        })

    # Baseline ML inference
    phishing_prob = 0.5 # Default middle ground
    
    if model_loaded:
        try:
            prob = model.predict_proba([features])[0] # [P(Safe), P(Phishing)]
            phishing_prob = float(prob[1])
        except Exception as e:
            print(f"Error during ML inference: {e}")
            phishing_prob = run_fallback_score(feature_values) / 100.0
    else:
        phishing_prob = run_fallback_score(feature_values) / 100.0

    # Expert Rules Adjustments
    adjustments = 0.0
    
    # Rule 1: IP Address (extremely suspicious for normal websites)
    if feature_values['ip_address'] == 1:
        adjustments += 0.40
        
    # Rule 2: '@' Symbol (almost 100% phishing indicator in URLs)
    if feature_values['num_at'] > 0:
        adjustments += 0.45
        
    # Rule 3: Brand name / Sensitive keywords hijacking in domain name
    hostname_lower = parsed.netloc.lower()
    suspicious_keywords = ['paypal', 'netflix', 'amazon', 'ebay', 'login', 'secure', 'verify', 'signin', 'bank', 'update', 'account', 'recovery']
    has_keyword = any(kw in hostname_lower for kw in suspicious_keywords)
    
    is_official = False
    for kw in ['paypal', 'netflix', 'amazon', 'ebay', 'microsoft', 'apple', 'github']:
        if kw in domain_name and domain_name == f"{kw}.com":
            is_official = True
            
    if has_keyword and not is_official:
        adjustments += 0.35
        # Tag explanation for the user
        explanations['hostname_length']['desc'] += " WARNING: Suspicious brand-mimicking keyword detected in the hostname!"
        explanations['hostname_length']['status'] = 'danger'
        
    # Rule 4: URL Shortener
    if feature_values['is_shortened'] == 1:
        adjustments += 0.15
        
    # Rule 5: Excess hyphens in domain (legitimate sites rarely have multiple hyphens)
    domain_hyphens = ext.domain.count('-')
    if domain_hyphens >= 2:
        adjustments += 0.20

    # Apply adjustments to baseline probability
    final_phishing_prob = min(max(phishing_prob + adjustments, 0.0), 1.0)
    
    # Determine final verdict
    if final_phishing_prob >= 0.50:
        result = 'Phishing'
        confidence = final_phishing_prob * 100
    else:
        result = 'Safe'
        confidence = (1.0 - final_phishing_prob) * 100

    return jsonify({
        'url': url_input,
        'cleaned_url': url_cleaned,
        'result': result,
        'confidence': round(confidence, 1),
        'features': explanations,
        'ml_mode': model_loaded
    })

def run_fallback_score(feature_values):
    """Fallback scoring in case the machine learning model fails to load."""
    score = 0
    if feature_values['url_length'] > 75: score += 20
    if feature_values['ip_address'] == 1: score += 40
    if feature_values['num_dots'] > 4: score += 15
    if feature_values['num_at'] > 0: score += 30
    if feature_values['has_http_in_path'] == 1: score += 25
    if feature_values['is_shortened'] == 1: score += 15
    if feature_values['num_subdomains'] > 2: score += 20
    if feature_values['digit_ratio'] > 0.25: score += 10
    return min(score, 100)

if __name__ == '__main__':
    app.run(debug=True, port=5001)
