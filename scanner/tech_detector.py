# scanner/tech_detector.py

import re

class TechDetector:
    """
    Detect frontend, server, and CDN technologies.
    """

    FRONTEND_PATTERNS = {
        "React.js (SPA)": ["react", "data-reactroot"],
        "Angular.js (SPA)": ["angular", "ng-version"],
        "Vue.js (SPA)": ["vue", "id=\"app\""],
        "Svelte (SPA)": ["svelte"],
        "Next.js (SSR/Hybrid)": ["nextjs", "data-nextjs"],
        "Nuxt.js (SSR/Hybrid)": ["nuxt", "data-nuxt"],
        "Sapper (SSR/Hybrid)": ["sapper"],
        "Astro (SSR/Hybrid)": ["astro"],
        "Ember.js": ["ember"],
        "Backbone.js": ["backbone"]
    }

    CDN_PATTERNS = {
        "Akamai": ["X-Akamai-Transformed"],
        "Cloudflare": ["CF-Cache-Status", "CF-RAY"],
        "AWS CloudFront": ["X-Amz-Cf-Id"],
        "Fastly": ["X-Served-By", "X-Cache"],
    }

    def __init__(self, html: str, headers: dict):
        self.html = html.lower()
        # normalize headers to lower-case keys
        self.headers = {k.lower(): v for k, v in headers.items()}

    def detect_frontend(self) -> str:
        for fw, patterns in self.FRONTEND_PATTERNS.items():
            for p in patterns:
                if p in self.html:
                    return fw
        return "Unknown"

    def detect_server(self) -> str:
        return self.headers.get("server", "Unknown")

    def detect_cdn(self) -> str:
        for cdn_name, patterns in self.CDN_PATTERNS.items():
            for p in patterns:
                if p.lower() in self.headers:
                    return cdn_name
        return "None"

    def detect_all(self) -> dict:
        return {
            "frontend": self.detect_frontend(),
            "server": self.detect_server(),
            "cdn": self.detect_cdn()
        }


# -------------------
# Example usage
# -------------------
if __name__ == "__main__":
    from crawler import Crawler

    url = input("Enter URL to scan: ").strip()
    crawler = Crawler(url)
    html, headers, _ = crawler.fetch()
    if html:
        detector = TechDetector(html, headers)
        report = detector.detect_all()
        for k, v in report.items():
            print(f"{k}: {v}")
    else:
        print("Failed to fetch the URL.")