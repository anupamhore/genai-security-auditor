# scanner/crawler.py

import requests
from urllib.parse import urlparse

class Crawler:
    def __init__(self, url: str):
        self.url = self._normalize_url(url)
        self.response = None

    def _normalize_url(self, url: str) -> str:
        """Ensure URL has scheme (http/https)"""
        parsed = urlparse(url)
        if not parsed.scheme:
            url = "https://" + url  # default to https
        return url

    def fetch(self, timeout: int = 10, retries: int = 2):
        """
        Fetch the URL and store the response.
        Returns a tuple: (html, status_code, headers, cookies)
        """
        for attempt in range(retries + 1):
            try:
                self.response = requests.get(
                    self.url,
                    timeout=timeout,
                    headers={"User-Agent": "SentinelAI/1.0"}
                )
                html = self.response.text
                status_code = self.response.status_code
                headers = dict(self.response.headers)
                cookies = requests.utils.dict_from_cookiejar(self.response.cookies)
                return html, status_code, headers, cookies
            except requests.exceptions.RequestException as e:
                print(f"[WARN] Attempt {attempt+1} failed: {e}")
        print("[ERROR] Could not fetch URL after retries.")
        return "", None, {}, {}

    def get_status_code(self) -> int:
        if self.response:
            return self.response.status_code
        return None

    def get_headers(self) -> dict:
        if self.response:
            return dict(self.response.headers)
        return {}

    def get_html(self) -> str:
        if self.response:
            return self.response.text
        return ""

    def get_cookies(self) -> dict:
        if self.response:
            return requests.utils.dict_from_cookiejar(self.response.cookies)
        return {}

# Example usage
if __name__ == "__main__":
    url = input("Enter URL to scan: ").strip()
    crawler = Crawler(url)
    html, status, headers, cookies = crawler.fetch()
    if status:
        print("Status Code:", status)
        print("Headers:", headers)
        print("Cookies:", cookies)
        print("HTML Length:", len(html))
    else:
        print("Failed to fetch the URL.")