import re
import tldextract

# --- Whitelisted known-safe root domains ---
WHITELISTED_DOMAINS = {
    "google.com", "youtube.com", "gmail.com", "amazon.com", "microsoft.com",
    "apple.com", "wikipedia.org", "github.com", "python.org", "interpark.com",
    "sony.com", "loc.gov"
}

# --- Suspicious keywords commonly found in phishing URLs ---
SUSPICIOUS_KEYWORDS = [
    "login", "signin", "verify", "update", "banking", "account",
    "secure", "ebay", "paypal", "free", "confirm", "gift", "bonus"
]

# --- Brand names often impersonated ---
BRANDS = ["paypal", "google", "apple", "microsoft", "amazon", "ebay", 
          "netflix", "bank", "instagram", "facebook"]

def get_base_domain(url: str) -> str:
    """Extract the registered base domain using tldextract."""
    ext = tldextract.extract(url)
    if not ext.domain or not ext.suffix:
        return ""
    return f"{ext.domain}.{ext.suffix}"

def looks_like_impersonation(url_lower: str, base_domain: str) -> bool:
    """Detect if a brand name appears outside its real root domain."""
    ext = tldextract.extract(url_lower)
    subdomain = ext.subdomain.lower()
    path = url_lower.lower()
    for brand in BRANDS:
        # If brand appears in subdomain or path but not in correct root domain
        if brand in subdomain or (brand in path and brand not in base_domain):
            if not base_domain.endswith(f"{brand}.com"):
                return True
    return False

def extract_features(url: str) -> dict:
    """
    Extract numeric/binary features indicating potential maliciousness.
    Thresholds and rules updated based on dataset analysis.
    """
    url_lower = url.strip().lower()
    base_domain = get_base_domain(url_lower)
    domain_match = re.findall(r'://([^/]+)', url_lower)
    domain = domain_match[0] if domain_match else url_lower.split('/')[0]

    features = {}

    # --- Heuristic features ---
    features['is_whitelisted'] = int(base_domain in WHITELISTED_DOMAINS)
    features['impersonation'] = int(looks_like_impersonation(url_lower, base_domain))
    features['suspicious_keyword'] = int(any(k in url_lower for k in SUSPICIOUS_KEYWORDS))
    
    # Updated thresholds based on dataset
    features['long_numeric_seq'] = int(bool(re.search(r"\d{3,}", url_lower)))  # bad URLs avg ~8 digits
    features['excessive_hyphens'] = int(domain.count("-") > 3)                 # hyphens less predictive
    features['long_url'] = int(len(url_lower) > 50)                             # bad URLs avg ~63 chars
    features['at_symbol'] = int(bool(re.search(r"(@|%40)", url_lower)))
    features['deep_path'] = int(len(url_lower.split("/")) > 5)                  # less strict
    features['many_subdomains'] = int(domain.count(".") > 2)                    # bad avg ~2.77 dots
    features['encoded_chars'] = int(bool(re.search(r"%[0-9a-fA-F]{2}", url_lower)))
    features['repeated_chars'] = int(bool(re.search(r"(.)\1{3,}", url_lower)))
    features['https'] = int(url_lower.startswith("https://"))

    # Strong indicators present in dataset
    features['has_login'] = int("login" in url_lower)
    features['has_secure'] = int("secure" in url_lower)
    features['has_verify'] = int("verify" in url_lower)

    return features

def rule_classify(url: str) -> dict:
    features = extract_features(url)
    explanation = []
    score = 0

    if features['is_whitelisted']:
        explanation.append("Domain is whitelisted; likely benign.")
        return {"classification": "Safe", "explanation": explanation, "features": features}

    # --- Weighted scoring with explanations ---
    if features['impersonation']:
        score += 3
        explanation.append("This URL may be impersonating a known brand.")
    if features['suspicious_keyword']:
        score += 2
        explanation.append("URL contains suspicious keywords like login, verify, or secure.")
    if features['long_numeric_seq']:
        score += 2
        explanation.append("URL has long numeric sequences which are common in phishing.")
    if features['long_url']:
        score += 1.5
        explanation.append("URL is unusually long, which can indicate phishing.")
    if features['at_symbol']:
        score += 2
        explanation.append("URL contains '@', which can be used to mask malicious domains.")
    if features['deep_path']:
        score += 1
        explanation.append("URL path is very deep, sometimes used in phishing sites.")
    if features['many_subdomains']:
        score += 1
        explanation.append("URL has many subdomains, which can hide malicious domains.")
    if features['encoded_chars']:
        score += 1
        explanation.append("URL contains encoded characters like %20, which may hide content.")
    if features['repeated_chars']:
        score += 1
        explanation.append("URL contains repeated characters, sometimes used in attacks.")
    if features['has_login']:
        score += 3
        explanation.append("URL explicitly contains 'login', a common phishing lure.")
    if features['has_secure']:
        score += 2
        explanation.append("URL explicitly contains 'secure', which can be misleading.")
    if features['has_verify']:
        score += 2
        explanation.append("URL explicitly contains 'verify', often used in phishing.")

    # --- Classification thresholds ---
    if score < 2:
        classification = "Safe"
        explanation.append("No strong malicious indicators detected.")
    elif score < 5:
        classification = "Suspicious"
    else:
        classification = "High Risk"
        explanation.append("Multiple red flags detected; URL is likely unsafe.")

    return {"classification": classification, "explanation": explanation, "features": features}
rule_classify_fun = rule_classify
