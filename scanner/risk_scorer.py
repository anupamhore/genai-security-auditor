# scanner/risk_scorer.py

class RiskScorer:
    """
    Calculate numeric security score (0-100) based on OWASP analysis,
    SSL validation, and sensitive file exposures.
    """

    # Configurable risk weights
    WEIGHTS = {
        "High": 20,
        "Medium": 10,
        "Low": 5,
        "OK": 0
    }

    SSL_WEIGHT = 10
    SENSITIVE_FILE_WEIGHT = 10

    def __init__(self, owasp_analysis: dict, ssl_info: dict, sensitive_files: dict):
        self.owasp = owasp_analysis
        self.ssl = ssl_info
        self.sensitive = sensitive_files

    def calculate_score(self) -> int:
        score = 100

        # -------------------
        # Reduce score based on OWASP risks
        # -------------------
        for key, info in self.owasp.items():
            risk = info.get("risk", "Low")
            deduction = self.WEIGHTS.get(risk, 0)
            score -= deduction

        # -------------------
        # SSL check
        # -------------------
        if not self.ssl.get("valid", False):
            score -= self.SSL_WEIGHT

        # -------------------
        # Sensitive file exposure
        # -------------------
        if any(v == 200 for v in self.sensitive.values()):
            score -= self.SENSITIVE_FILE_WEIGHT

        # -------------------
        # Ensure 0-100
        # -------------------
        score = max(0, min(100, score))
        return score


# -------------------
# Example usage
# -------------------
if __name__ == "__main__":
    sample_owasp = {
        "XSS": {"risk": "High"},
        "Clickjacking": {"risk": "Medium"},
        "Sensitive Data Exposure": {"risk": "Medium"},
        "Referrer Leakage": {"risk": "Low"},
        "Permissions Policy": {"risk": "OK"}
    }

    ssl_info = {"valid": False}
    sensitive_files = {".env": 200, ".git/config": 403, "robots.txt": 200}

    scorer = RiskScorer(sample_owasp, ssl_info, sensitive_files)
    print("Calculated Security Score:", scorer.calculate_score())