# scanner/backend_analyzer.py

import re

class BackendAnalyzer:
    """
    Detect backend server, frameworks, and databases from headers, HTML, cookies.
    """

    BACKEND_PATTERNS = {
        "Node.js": ["express", "nextjs", "nest", "fastify"],
        "Python": ["django", "flask", "fastapi"],
        "Java": ["spring", "quarkus", "struts"],
        ".NET": ["asp.net", "dotnet"],
        "PHP": ["laravel", "wordpress", "joomla", "drupal"],
        "Golang": ["gin", "echo", "fiber"],
        "Ruby": ["rails", "sinatra"]
    }

    DATABASE_PATTERNS = {
        "MySQL": ["mysql"],
        "PostgreSQL": ["postgres", "psql"],
        "MongoDB": ["mongodb"],
        "Redis": ["redis"],
        "SQLite": ["sqlite"]
    }

    COOKIE_PATTERNS = {
        ".NET": [".aspnetcore.session"],
        "PHP": ["laravel_session", "phpsessid"],
        "Django": ["csrftoken", "sessionid"]
    }

    def __init__(self, html: str, headers: dict, cookies: dict = None):
        self.html = html.lower()
        self.headers = {k.lower(): v.lower() for k, v in headers.items()}
        self.cookies = {k.lower(): v for k, v in (cookies or {}).items()}

    # ------------------------
    # Detect server type
    # ------------------------
    def detect_server(self) -> str:
        server = self.headers.get("server", "")
        return server if server else "Unknown"

    # ------------------------
    # Detect backend frameworks
    # ------------------------
    def detect_frameworks(self) -> list:
        frameworks = []

        # Check headers
        x_powered_by = self.headers.get("x-powered-by", "")
        content_html = self.html

        for backend, patterns in self.BACKEND_PATTERNS.items():
            for pattern in patterns:
                if pattern.lower() in content_html or pattern.lower() in x_powered_by:
                    frameworks.append(f"{backend} ({pattern})")

        # Check cookies
        for backend, cookie_patterns in self.COOKIE_PATTERNS.items():
            for c in cookie_patterns:
                if c.lower() in self.cookies:
                    frameworks.append(f"{backend} (via cookie)")

        return list(set(frameworks))  # remove duplicates

    # ------------------------
    # Detect potential databases
    # ------------------------
    def detect_databases(self) -> list:
        databases = []
        for db, patterns in self.DATABASE_PATTERNS.items():
            for p in patterns:
                if p.lower() in self.html:
                    databases.append(db)
        return list(set(databases))

    # ------------------------
    # Full detection report
    # ------------------------
    def detect_all(self) -> dict:
        return {
            "server": self.detect_server(),
            "frameworks_detected": self.detect_frameworks(),
            "databases_detected": self.detect_databases()
        }


# ------------------------
# Example usage
# ------------------------
if __name__ == "__main__":
    from crawler import Crawler

    url = input("Enter URL: ").strip()
    crawler = Crawler(url)
    if crawler.fetch():
        headers = crawler.get_headers()
        html = crawler.get_html()
        cookies = {}  # optional if you capture cookies from requests

        backend = BackendAnalyzer(html, headers, cookies)
        report = backend.detect_all()
        for k, v in report.items():
            print(f"{k}: {v}")
    else:
        print("Failed to fetch URL.")