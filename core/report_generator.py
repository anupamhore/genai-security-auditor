# core/report_generator.py

import os
import sys
import json
import ssl
import socket
from pathlib import Path
from urllib.parse import urlparse
from datetime import datetime
import requests

# -----------------------
# Add project root to sys.path
# -----------------------
ROOT_DIR = Path(__file__).resolve().parent.parent
sys.path.append(str(ROOT_DIR))

# -----------------------
# Imports
# -----------------------
from scanner.crawler import Crawler
from scanner.head_analyzer import HeaderAnalyzer
from scanner.tech_detector import TechDetector
from scanner.backend_analyzer import BackendAnalyzer
from scanner.risk_scorer import RiskScorer
# from scanner.executive_summary import ExecutiveSummary
from scanner.executive_summary import ExecutiveSummaryV2
from scanner.recommendation_engine import RecommendationEngine

# Optional PDF export
try:
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import letter
    from reportlab.pdfgen import canvas
    from reportlab.platypus import Table, TableStyle
    PDF_ENABLED = True
except ImportError:
    PDF_ENABLED = False


class ReportGenerator:
    def __init__(self, url: str):
        self.url = url
        self.report_dir = ROOT_DIR / "reports"
        os.makedirs(self.report_dir, exist_ok=True)

        self.html = ""
        self.status_code = None
        self.headers = {}
        self.cookies = {}
        self.security_analysis = {}
        self.tech_stack = {}
        self.backend_info = {}
        self.ssl_info = {}
        self.sensitive_files = {}
        self.owasp_analysis = {}
        self.executive_summary = {}
        self.recommendations = []
        self.overall_security_score = 0
        self.risk_level = "Unknown"

    # -----------------------
    # Step 1: Crawl the URL
    # -----------------------
    def crawl_url(self):
        crawler = Crawler(self.url)
        self.html, self.status_code, self.headers, self.cookies = crawler.fetch()

    # -----------------------
    # Step 2: Analyze headers
    # -----------------------
    def analyze_headers(self):
        analyzer = HeaderAnalyzer(self.headers)
        self.security_analysis = analyzer.analyze()

    # -----------------------
    # Step 3a: Detect tech stack
    # -----------------------
    def detect_tech_stack(self):
        detector = TechDetector(self.html, self.headers)
        self.tech_stack = detector.detect_all()

    # -----------------------
    # Step 3b: Detect backend
    # -----------------------
    def detect_backend(self):
        self.backend_info = BackendAnalyzer(self.html, self.headers, self.cookies).detect_all()

    # -----------------------
    # Step 4: Check SSL certificate
    # -----------------------
    def check_ssl(self):
        parsed = urlparse(self.url)
        hostname = parsed.hostname
        port = parsed.port or 443
        result = {"valid": False, "issuer": {}, "error": None}
        try:
            context = ssl.create_default_context()
            with socket.create_connection((hostname, port), timeout=5) as sock:
                with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                    cert = ssock.getpeercert()
                    result["valid"] = True
                    issuer = {}
                    for item in cert.get("issuer", []):
                        for kv in item:
                            if len(kv) == 2:
                                issuer[kv[0]] = kv[1]
                    result["issuer"] = issuer
        except Exception as e:
            result["error"] = str(e)
        self.ssl_info = result

    # -----------------------
    # Step 5: Check sensitive files
    # -----------------------
    def check_sensitive_files(self):
        sensitive_files = [".env", ".git/config", "robots.txt"]
        results = {}
        for file in sensitive_files:
            try:
                resp = requests.get(f"{self.url.rstrip('/')}/{file}", timeout=5)
                results[file] = resp.status_code
            except:
                results[file] = None
        self.sensitive_files = results

    # -----------------------
    # Step 6: OWASP 2021 Analysis
    # -----------------------
    def analyze_owasp(self):
        headers = self.security_analysis
        ssl = self.ssl_info
        sensitive = self.sensitive_files

        owasp = {}
        owasp['XSS'] = {"risk": "High" if not headers.get("Content-Security-Policy", {}).get("present") else "Low", "header": "Content-Security-Policy"}
        owasp['Clickjacking'] = {"risk": "Medium" if not headers.get("X-Frame-Options", {}).get("present") else "Low", "header": "X-Frame-Options"}
        owasp['Sensitive Data Exposure'] = {"risk": "High" if not ssl.get("valid") else "Medium", "ssl": ssl.get("issuer")}
        owasp['Referrer Leakage'] = {"risk": "Low" if not headers.get("Referrer-Policy", {}).get("present") else "OK", "header": "Referrer-Policy"}
        owasp['Permissions Policy'] = {"risk": "Low" if not headers.get("Permissions-Policy", {}).get("present") else "OK", "header": "Permissions-Policy"}
        sensitive_risk = "High" if any(v == 200 for v in sensitive.values()) else "Low"
        owasp['Sensitive Files Exposure'] = {"risk": sensitive_risk, "files": {k: v for k, v in sensitive.items() if v == 200}}
        self.owasp_analysis = owasp

    # -----------------------
    # Step 7: Risk scoring
    # -----------------------
    def calculate_risk_score(self):
        scorer = RiskScorer(self.owasp_analysis, self.ssl_info, self.sensitive_files)
        self.overall_security_score = scorer.calculate_score()
        # optional: you can add self.risk_level = scorer.get_risk_level() if implemented

    # -----------------------
    # Step 8: Executive summary
    # -----------------------
    def generate_executive_summary(self):
        summary = ExecutiveSummaryV2(
        security_analysis=self.security_analysis,
        owasp_analysis=self.owasp_analysis,
        ssl_info=self.ssl_info,
        sensitive_files=self.sensitive_files,
        backend_info=self.backend_info
        )
        self.executive_summary = summary.generate()
        # summary = ExecutiveSummary(self.owasp_analysis, self.ssl_info, self.sensitive_files)
        # self.executive_summary = summary.generate()

    # -----------------------
    # Step 9: Recommendations
    # -----------------------
    def generate_recommendations(self):
        engine = RecommendationEngine(self.owasp_analysis)
        self.recommendations = engine.generate()

    # -----------------------
    # Step 10: Generate final JSON report
    # -----------------------
    def generate_report(self):
        report = {
            "url": self.url,
            "fetched_at": str(datetime.utcnow()),
            "status_code": self.status_code,
            "executive_summary": self.executive_summary,
            "overall_security_score": self.overall_security_score,
            "risk_level": self.risk_level,
            "recommendations": self.recommendations,
            "headers": self.headers,
            "cookies": self.cookies,
            "security_analysis": self.security_analysis,
            "tech_stack": self.tech_stack,
            "backend_info": self.backend_info,
            "ssl_info": self.ssl_info,
            "sensitive_files": self.sensitive_files,
            "owasp_analysis": self.owasp_analysis
        }
        filename = os.path.join(
            self.report_dir, f"report_{str(datetime.utcnow()).replace(' ', '_').replace(':','')}.json"
        )
        with open(filename, "w") as f:
            json.dump(report, f, indent=4)
        print(f"[INFO] JSON report saved at: {filename}")

        if PDF_ENABLED:
            self.generate_pdf(filename.replace(".json", ".pdf"), report)

        return filename

    # -----------------------
    # Optional PDF generation
    # -----------------------
    def generate_pdf(self, pdf_path, report):
        c = canvas.Canvas(pdf_path, pagesize=letter)
        width, height = letter
        c.setTitle(f"Security Report: {report['url']}")

        y = height - 50
        c.setFont("Helvetica-Bold", 16)
        c.drawString(50, y, f"Security Report: {report['url']}")
        y -= 30

        # --- Executive Summary ---
        c.setFont("Helvetica-Bold", 14)
        c.drawString(50, y, "Executive Summary")
        y -= 20
        summary = report['executive_summary']
        overall_score = report.get('overall_security_score', 0)
        risk_level = report.get('risk_level', 'Unknown')

        # Color based on score
        if overall_score >= 80:
            score_color = colors.green
        elif overall_score >= 50:
            score_color = colors.orange
        else:
            score_color = colors.red

        c.setFont("Helvetica", 12)
        c.setFillColor(score_color)
        c.drawString(60, y, f"Overall Security Score: {overall_score}/100  (Risk Level: {risk_level})")
        c.setFillColor(colors.black)
        y -= 20
        for k, v in summary.items():
            c.drawString(60, y, f"{k}: {v}")
            y -= 15
        y -= 10

        # --- OWASP Analysis ---
        c.setFont("Helvetica-Bold", 14)
        c.drawString(50, y, "OWASP 2021 Analysis")
        y -= 20

        owasp = report.get('owasp_analysis', {})
        data = [["Category", "Risk", "Details"]]
        for k, v in owasp.items():
            risk = v.get("risk", "")
            # Color coding in table
            if risk in ["High", "Critical"]:
                color = colors.red
            elif risk == "Medium":
                color = colors.orange
            else:
                color = colors.green
            details = str(v.get("header") or v.get("ssl") or v.get("files") or "")
            data.append([k, risk, details])

        table = Table(data, colWidths=[150, 100, 250])
        style = TableStyle([
            ('BACKGROUND', (0,0), (-1,0), colors.lightgrey),
            ('TEXTCOLOR',(0,1),(-1,-1),colors.black),
            ('ALIGN',(1,1),(-1,-1),'CENTER'),
            ('GRID', (0,0), (-1,-1), 0.5, colors.grey)
        ])
        # Color rows based on risk
        for i, row in enumerate(data[1:], start=1):
            risk = row[1]
            if risk in ["High", "Critical"]:
                style.add('TEXTCOLOR', (0,i), (-1,i), colors.red)
            elif risk == "Medium":
                style.add('TEXTCOLOR', (0,i), (-1,i), colors.orange)
            else:
                style.add('TEXTCOLOR', (0,i), (-1,i), colors.green)

        table.setStyle(style)
        table.wrapOn(c, width, height)
        table.drawOn(c, 50, y - len(data)*18)
        y -= len(data)*18 + 30

        # --- Recommendations ---
        c.setFont("Helvetica-Bold", 14)
        c.drawString(50, y, "Recommendations")
        y -= 20
        c.setFont("Helvetica", 12)
        for rec in report.get('recommendations', []):
            issue = rec.get('issue')
            sev = rec.get('severity')
            fix = rec.get('recommended_fix')
            # color by severity
            if sev == "High":
                c.setFillColor(colors.red)
            elif sev == "Medium":
                c.setFillColor(colors.orange)
            else:
                c.setFillColor(colors.green)
            c.drawString(60, y, f"[{sev}] {issue}: {fix}")
            y -= 15
            c.setFillColor(colors.black)
        c.save()
        print(f"[INFO] PDF report saved at: {pdf_path}")

    # -----------------------
    # Run full pipeline
    # -----------------------
    def run(self):
        print("[INFO] Crawling URL...")
        self.crawl_url()

        print("[INFO] Analyzing headers...")
        self.analyze_headers()

        print("[INFO] Detecting frontend tech stack...")
        self.detect_tech_stack()

        print("[INFO] Detecting backend frameworks...")
        self.detect_backend()

        print("[INFO] Checking SSL certificate...")
        self.check_ssl()

        print("[INFO] Checking sensitive files...")
        self.check_sensitive_files()

        print("[INFO] Performing OWASP 2021 analysis...")
        self.analyze_owasp()

        print("[INFO] Calculating risk score...")
        self.calculate_risk_score()

        print("[INFO] Generating executive summary...")
        self.generate_executive_summary()

        print("[INFO] Generating recommendations...")
        self.generate_recommendations()

        print("[INFO] Generating final report...")
        return self.generate_report()


# -----------------------
# Example usage
# -----------------------
if __name__ == "__main__":
    url_to_scan = "https://www.pos.com.my/"
    rg = ReportGenerator(url_to_scan)
    rg.run()