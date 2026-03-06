# scanner/executive_summary.py

from .risk_scorer import RiskScorer
from .recommendation_engine import RecommendationEngine

# OWASP 2021 categories for reference
OWASP_2021_CATEGORIES = [
    "Broken Access Control",
    "Cryptographic Failures",
    "Injection",
    "Insecure Design",
    "Security Misconfiguration",
    "Vulnerable and Outdated Components",
    "Identification and Authentication Failures",
    "Software and Data Integrity Failures",
    "Security Logging and Monitoring Failures",
    "Server-Side Request Forgery (SSRF)"
]

class ExecutiveSummary:
    def __init__(self, owasp_analysis: dict, ssl_info: dict, sensitive_files: dict):
        self.risk_scorer = RiskScorer(owasp_analysis, ssl_info, sensitive_files)
        self.owasp = owasp_analysis

    def generate(self) -> dict:
        score = self.risk_scorer.calculate_score()
        summary = {
            "overall_security_score": score,
            "risk_level": self._risk_level(score),
            "critical_issues": self._count_issues("High"),
            "medium_issues": self._count_issues("Medium"),
            "low_issues": self._count_issues("Low"),
            "secure_configurations": self._count_issues("OK"),
            "summary_note": "Security posture evaluated based on OWASP 2021 header analysis, SSL validation, and sensitive file exposure.",
            "missing_categories": self._missing_categories()
        }
        return summary

    def _risk_level(self, score: int) -> str:
        if score >= 80:
            return "Low"
        elif score >= 50:
            return "Moderate"
        else:
            return "High"

    def _count_issues(self, severity: str) -> int:
        return sum(1 for v in self.owasp.values() if v.get("risk") == severity)

    def _missing_categories(self) -> list:
        """Return OWASP categories not detected in the scan"""
        missing = []
        for cat in OWASP_2021_CATEGORIES:
            if cat not in self.owasp:
                missing.append(cat)
        return missing
    


# -----------------------------
# New V2 Executive Summary
# -----------------------------
class ExecutiveSummaryV2:
    """
    Enhanced executive summary:
    - Highlights code / header / file causing risk
    - Shows risk level, score, business impact, and recommendation
    - Ready for dashboard display
    """
    INDUSTRY_STANDARDS = {
        "overall_security_score": {
            "Excellent": 90,
            "Good": 75,
            "Moderate": 50,
            "Low": 30
        }
    }

    SEVERITY_COLOR = {
        "Critical": "red",
        "High": "orange",
        "Medium": "yellow",
        "Low": "green",
        "OK": "green"
    }

    def __init__(self, security_analysis: dict, owasp_analysis: dict,
                 ssl_info: dict, sensitive_files: dict, backend_info: dict):
        self.security_analysis = security_analysis
        self.owasp_analysis = owasp_analysis
        self.ssl_info = ssl_info
        self.sensitive_files = sensitive_files
        self.backend_info = backend_info
        self.risk_scorer = RiskScorer(owasp_analysis, ssl_info, sensitive_files)
        self.recommendation_engine = RecommendationEngine(owasp_analysis,sensitive_files)

    def generate(self) -> dict:
        overall_score = self.risk_scorer.calculate_score()
        risk_level = self.risk_scorer.get_risk_level() if hasattr(self.risk_scorer, "get_risk_level") else self._map_score_to_risk(overall_score)

        issues = []

        #Get recommendations for all issues
        recommendations = self.recommendation_engine.generate()

        for rec in recommendations:
            severity = rec["severity"]
            issue = {
                "name": rec["issue"],
                "severity": severity,
                "color": self.SEVERITY_COLOR.get(severity, "grey"),
                "technical_cause": rec["issue"],
                "recommendation": rec["recommended_fix"],
                "owasp_category": rec.get("owasp_category"),
                "business_impact": self._business_impact(severity)
            }
            issues.append(issue)


        # OWASP issues
        # for key, val in self.owasp_analysis.items():
        #     severity = val.get("risk", "Low")
        #     issue = {
        #         "name": key,
        #         "severity": severity,
        #         "color": self.SEVERITY_COLOR.get(severity, "grey"),
        #         "technical_cause": val.get("header") or val.get("ssl") or val.get("files"),
        #         "recommendation": self.recommendation_engine.RECOMMENDATIONS.get(key, "Review manually"),
        #         "business_impact": self._business_impact(severity)
        #     }
        #     issues.append(issue)

        summary = {
            "overall_security_score": overall_score,
            "risk_level": risk_level,
            "industry_standard_score": self._industry_standard(overall_score),
            "issues": issues,
            "summary_note": "Each issue shows technical cause, risk severity, business impact, and recommended fix."
        }

        return summary

    def _map_score_to_risk(self, score: int) -> str:
        if score >= 80:
            return "Low"
        elif score >= 50:
            return "Moderate"
        else:
            return "High"

    def _industry_standard(self, score: int) -> str:
        standards = self.INDUSTRY_STANDARDS["overall_security_score"]
        for level, threshold in standards.items():
            if score >= threshold:
                return level
        return "Low"

    def _business_impact(self, severity: str) -> str:
        mapping = {
            "Critical": "Immediate action required; potential data breach or regulatory risk.",
            "High": "Significant risk; may cause system compromise or data exposure.",
            "Medium": "Moderate risk; could lead to partial data exposure or configuration issues.",
            "Low": "Low risk; minor or informational issue.",
            "OK": "No action required."
        }
        return mapping.get(severity, "Unknown")
    


    # ''''
    # How to make this project look like a $50M cybersecurity SaaS product.
    # '''