import re
from urllib.parse import urlparse
import tldextract

SHORTENING_DOMAINS = {
    'bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'rebrand.ly', 'ow.ly', 'is.gd',
    'buff.ly', 'adf.ly', 'bit.do', 'lnkd.in', 'db.tt', 'qr.ae', 'ity.im',
    'q.gs', 'po.st', 'bc.vc', 'twitthis.com', 'u.to', 'j.mp', 'buzurl.com',
    'cutt.us', 'u.bb', 'yourls.org', 'x.co', 'prettylinkpro.com', 'scrnch.me',
    'filoops.info', 'vzturl.com', 'qr.net', '1url.com', 'tweez.me', 'v.gd',
    'tr.im', 'link.zip.net'
}

SUSPICIOUS_WORDS = re.compile(
    r'(signin|verify|login|secure|bank|update|paypal|ebay|amazon|netflix|online|account)',
    re.IGNORECASE
)

# IP address regex pattern
IP_PATTERN = re.compile(
    r'^(?:[0-9]{1,3}\.){3}[0-9]{1,3}$|'  # IPv4
    r'^0x[0-9a-fA-F]{1,8}(?:\.0x[0-9a-fA-F]{1,8}){3}$|'  # Hex IPv4
    r'^([0-9a-fA-F]{1,4}:){7,7}[0-9a-fA-F]{1,4}$|'  # IPv6
    r'^([0-9a-fA-F]{1,4}:){1,7}:$|'
    r'^([0-9a-fA-F]{1,4}:){1,6}:[0-9a-fA-F]{1,4}$|'
    r'^([0-9a-fA-F]{1,4}:){1,5}(:[0-9a-fA-F]{1,4}){1,2}$|'
    r'^([0-9a-fA-F]{1,4}:){1,4}(:[0-9a-fA-F]{1,4}){1,3}$|'
    r'^([0-9a-fA-F]{1,4}:){1,3}(:[0-9a-fA-F]{1,4}){1,4}$|'
    r'^([0-9a-fA-F]{1,4}:){1,2}(:[0-9a-fA-F]{1,4}){1,5}$|'
    r'^[0-9a-fA-F]{1,4}:((:[0-9a-fA-F]{1,4}){1,6})$|'
    r'^:((:[0-9a-fA-F]{1,4}){1,7}|:)$'
)

def clean_url(url):
    """Normalize URL by adding scheme if missing."""
    url = str(url).strip()
    if not url:
        return ""
    if not (url.startswith("http://") or url.startswith("https://")):
        url = "http://" + url
    return url

def extract_features(url):
    """Extract 14 lexical features from a URL."""
    url_cleaned = clean_url(url)
    if not url_cleaned:
        return [0] * 14
        
    try:
        parsed = urlparse(url_cleaned)
        hostname = parsed.netloc
        path = parsed.path
        query = parsed.query
    except Exception:
        hostname = ""
        path = ""
        query = ""
        
    # Feature 1: URL length
    url_length = len(url_cleaned)
    
    # Feature 2: Hostname length
    hostname_length = len(hostname)
    
    # Feature 3: IP Address present in hostname
    host_clean = hostname.split(':')[0] if ':' in hostname else hostname
    ip_address = 1 if IP_PATTERN.match(host_clean) else 0
    
    # Feature 4: Number of dots
    num_dots = url_cleaned.count('.')
    
    # Feature 5: Number of hyphens
    num_hyphens = url_cleaned.count('-')
    
    # Feature 6: Number of at symbols (@)
    num_at = url_cleaned.count('@')
    
    # Feature 7: Number of slashes (excluding http:// or https://)
    num_slashes = url_cleaned.count('/') - (2 if url_cleaned.startswith("http") else 0)
    
    # Feature 8: Number of question marks
    num_question = url_cleaned.count('?')
    
    # Feature 9: Number of equal signs
    num_equal = url_cleaned.count('=')
    
    # Feature 10: Number of subdomains
    try:
        ext = tldextract.extract(url_cleaned)
        subdomain = ext.subdomain
    except Exception:
        subdomain = ""
        
    if not subdomain:
        num_subdomains = 0
    else:
        num_subdomains = subdomain.count('.') + 1
        
    # Feature 11: HTTP/HTTPS in path/subdomain/query (suspicious redirection token)
    has_http_in_path = 1 if "http" in path or "http" in query or "http" in subdomain else 0
    
    # Feature 12: Is shortened URL
    is_shortened = 0
    try:
        domain_full = f"{ext.domain}.{ext.suffix}".lower()
        if domain_full in SHORTENING_DOMAINS or hostname.lower() in SHORTENING_DOMAINS:
            is_shortened = 1
    except Exception:
        pass
        
    # Feature 13: Ratio of digits to total characters
    digits = sum(c.isdigit() for c in url_cleaned)
    digit_ratio = digits / url_length if url_length > 0 else 0
    
    # Feature 14: Special characters count
    # Special characters: _, %, &, ?, =, -, @
    special_chars = sum(url_cleaned.count(char) for char in ['_', '%', '&', '?', '=', '-', '@'])
    
    return [
        url_length,
        hostname_length,
        ip_address,
        num_dots,
        num_hyphens,
        num_at,
        num_slashes,
        num_question,
        num_equal,
        num_subdomains,
        has_http_in_path,
        is_shortened,
        digit_ratio,
        special_chars
    ]

FEATURE_NAMES = [
    'url_length',
    'hostname_length',
    'ip_address',
    'num_dots',
    'num_hyphens',
    'num_at',
    'num_slashes',
    'num_question',
    'num_equal',
    'num_subdomains',
    'has_http_in_path',
    'is_shortened',
    'digit_ratio',
    'special_char_count'
]
