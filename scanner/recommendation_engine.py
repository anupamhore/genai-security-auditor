# scanner/recommendation_engine.py

class RecommendationEngine:
    """
    Generate actionable security recommendations based on OWASP analysis.
    """
    HEADER_RECOMMENDATIONS = {
        "Content-Security-Policy": "Add CSP header: default-src 'self'; script-src 'self'; object-src 'none';",
        "X-Frame-Options": "Add header: X-Frame-Options: DENY",
        "X-XSS-Protection": "Add header: X-XSS-Protection: 1; mode=block",
        "Strict-Transport-Security": "Ensure HSTS header is set correctly",
        "X-Content-Type-Options": "Add header: X-Content-Type-Options: nosniff",
        "Referrer-Policy": "Add Referrer-Policy header: no-referrer",
        "Permissions-Policy": "Add Permissions-Policy header to restrict access",
    }

    SENSITIVE_FILE_RECOMMENDATIONS = {
        ".env": "Restrict access to .env file via server configuration",
        ".git/config": "Restrict access to .git directory via server configuration",
        "robots.txt": "Review contents of robots.txt to avoid exposing sensitive paths"
    }

    def __init__(self, owasp_analysis: dict, sensitive_files: dict = None):
        self.owasp = owasp_analysis
        self.sensitive_files = sensitive_files or {}

    def generate(self) -> list[dict]:
        recommendations: list[dict] = []

        # Header-based recommendations
        for header, info in self.owasp.items():
            risk = info.get("risk", "Low")
            if risk in ["High", "Medium"]:
                recommendations.append({
                    "issue": header,
                    "severity": risk,
                    "recommended_fix": self.HEADER_RECOMMENDATIONS.get(header, "Review and fix"),
                    "owasp_category": info.get("owasp_category", "Security Misconfiguration")
                })

        # Sensitive files recommendations
        for file, status in self.sensitive_files.items():
            if status == 200:
                recommendations.append({
                    "issue": file,
                    "severity": "High",
                    "recommended_fix": self.SENSITIVE_FILE_RECOMMENDATIONS.get(file, "Restrict access"),
                    "owasp_category": "Sensitive Data Exposure"
                })

        return recommendations


# -------------------
# Example usage
# -------------------
if __name__ == "__main__":
    sample_owasp = {
        "Content-Security-Policy": {"risk": "High", "owasp_category": "Security Misconfiguration"},
        "X-Frame-Options": {"risk": "Medium", "owasp_category": "Security Misconfiguration"},
        "X-XSS-Protection": {"risk": "Medium", "owasp_category": "Security Misconfiguration"},
    }
    sensitive_files = {".env": 200, "robots.txt": 200}

    engine = RecommendationEngine(sample_owasp, sensitive_files)
    for rec in engine.generate():
        print(rec)