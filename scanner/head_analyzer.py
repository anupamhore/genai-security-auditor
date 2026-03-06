# scanner/header_analyzer.py

# Map headers to risk level and optionally to OWASP 2021 categories
SECURITY_HEADERS = {
    "Content-Security-Policy": {"risk": "High", "owasp": "Security Misconfiguration"},
    "X-Frame-Options": {"risk": "Medium", "owasp": "Security Misconfiguration"},
    "X-XSS-Protection": {"risk": "Medium", "owasp": "Security Misconfiguration"},
    "Strict-Transport-Security": {"risk": "High", "owasp": "Security Misconfiguration"},
    "X-Content-Type-Options": {"risk": "Medium", "owasp": "Security Misconfiguration"},
    "Referrer-Policy": {"risk": "Low", "owasp": "Security Misconfiguration"},
    "Permissions-Policy": {"risk": "Low", "owasp": "Security Misconfiguration"}
}

class HeaderAnalyzer:
    def __init__(self, headers: dict):
        # normalize header names to lower case for case-insensitive check
        self.headers = {k.lower(): v for k, v in headers.items()}

    def analyze(self) -> dict:
        report = {}
        for header, info in SECURITY_HEADERS.items():
            present = header.lower() in self.headers
            report[header] = {
                "present": present,
                "risk": "OK" if present else info["risk"],
                "owasp_category": info["owasp"]
            }
        return report

# Example usage
if __name__ == "__main__":
    from crawler import Crawler

    url = input("Enter URL to scan: ").strip()
    crawler = Crawler(url)
    html, status, headers = crawler.fetch()
    if status:
        analyzer = HeaderAnalyzer(headers)
        report = analyzer.analyze()
        for h, info in report.items():
            print(f"{h}: {info}")
    else:
        print("Failed to fetch the URL.")