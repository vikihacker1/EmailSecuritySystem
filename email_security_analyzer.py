#!/usr/bin/env python3
"""
Email Security & Spam Detection System - Core Analyzer
Advanced threat detection with machine learning and authentication validation
"""

import os
import re
import json
import pickle
from email.message import EmailMessage
from email import message_from_string
import hashlib
from datetime import datetime
from typing import Dict, List, Tuple, Optional
import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.naive_bayes import MultinomialNB
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score, classification_report
import pandas as pd

class EmailSecurityAnalyzer:
    """
    Comprehensive Email Spoofing and Spam Detection System
    Features: SPF/DKIM/DMARC validation, ML-based spam detection, 
    header analysis, and threat intelligence integration
    """

    def __init__(self):
        self.spam_model = None
        self.vectorizer = None
        self.threat_db = {}
        self.reputation_cache = {}
        self.detection_rules = self._load_detection_rules()
        self.initialize_models()

    def initialize_models(self):
        """Initialize and train spam detection models"""
        # Enhanced training data for better accuracy
        training_data = [
            # Spam examples
            ("Get rich quick! Make money now!", 1),
            ("Free lottery winner! Claim your prize!", 1),
            ("URGENT: Your account will be suspended", 1),
            ("Click here for amazing deals! Limited time!", 1),
            ("URGENT: Wire transfer needed immediately", 1),
            ("Congratulations! You've won $1,000,000", 1),
            ("Act now! This offer expires in 24 hours", 1),
            ("Free gift card! Click to claim now!", 1),
            ("Your password has expired. Verify now!", 1),
            ("Discount Viagra! Buy now!", 1),
            ("Work from home! Earn $5000 weekly!", 1),
            ("Nigerian prince needs your help", 1),
            ("IRS notice: Pay immediately or face arrest", 1),
            ("Banking alert: Suspicious activity detected", 1),
            ("Free iPhone! Limited quantity!", 1),
            # Legitimate examples
            ("Meeting scheduled for tomorrow at 2pm", 0),
            ("Please review the quarterly report", 0),
            ("Thanks for your presentation today", 0),
            ("Conference call details attached", 0),
            ("Project update and next steps", 0),
            ("Congratulations on your promotion!", 0),
            ("Reminder: Team lunch on Friday", 0),
            ("Invoice #12345 for services rendered", 0),
            ("Flight confirmation for your trip", 0),
            ("Password reset confirmation", 0),
            ("Weekly team meeting notes", 0),
            ("Budget approval required", 0),
            ("Client feedback on the proposal", 0),
            ("Training session scheduled", 0),
            ("Performance review meeting", 0)
        ]

        # Expand training data with keyword variations
        spam_keywords = ["free", "urgent", "click here", "make money", "winner", 
                        "claim now", "suspended", "verify account", "congratulations winner",
                        "limited time", "act now", "expires", "discount", "prize"]
        legitimate_keywords = ["meeting", "report", "project", "review", "update", 
                             "schedule", "team", "presentation", "conference", "training",
                             "budget", "client", "proposal", "invoice"]

        expanded_data = training_data.copy()

        # Generate more spam examples
        for keyword in spam_keywords:
            expanded_data.extend([
                (f"Amazing offer! {keyword} today only!", 1),
                (f"Don't miss out! {keyword} before it expires!", 1),
                (f"Limited time: {keyword} for massive savings!", 1),
                (f"Exclusive: {keyword} for VIP members!", 1)
            ])

        # Generate more legitimate examples
        for keyword in legitimate_keywords:
            expanded_data.extend([
                (f"Please join our {keyword} tomorrow", 0),
                (f"Regarding the {keyword} we discussed", 0),
                (f"Follow up on {keyword} status", 0),
                (f"Update on the {keyword} progress", 0)
            ])

        texts, labels = zip(*expanded_data)

        # Train TF-IDF vectorizer and models
        self.vectorizer = TfidfVectorizer(
            max_features=2000, 
            stop_words='english',
            ngram_range=(1, 2),
            min_df=2,
            max_df=0.8
        )
        X = self.vectorizer.fit_transform(texts)

        # Split data for evaluation
        X_train, X_test, y_train, y_test = train_test_split(
            X, labels, test_size=0.2, random_state=42, stratify=labels
        )

        # Train multiple models
        self.naive_bayes_model = MultinomialNB(alpha=0.1)
        self.random_forest_model = RandomForestClassifier(
            n_estimators=100, 
            random_state=42,
            max_depth=10,
            min_samples_split=5
        )

        self.naive_bayes_model.fit(X_train, y_train)
        self.random_forest_model.fit(X_train.toarray(), y_train)

        # Evaluate models
        nb_pred = self.naive_bayes_model.predict(X_test)
        rf_pred = self.random_forest_model.predict(X_test.toarray())

        nb_accuracy = accuracy_score(y_test, nb_pred)
        rf_accuracy = accuracy_score(y_test, rf_pred)

        print("✅ Machine learning models initialized and trained")
        print(f"📊 Naive Bayes Accuracy: {nb_accuracy:.2%}")
        print(f"📊 Random Forest Accuracy: {rf_accuracy:.2%}")

    def _load_detection_rules(self) -> Dict:
        """Load comprehensive detection rules"""
        return {
            "ceo_fraud": {
                "keywords": ["urgent", "wire transfer", "confidential", "board meeting", 
                           "immediate", "asap", "executive decision"],
                "sender_patterns": ["ceo", "president", "director", "executive", 
                                  "chief", "owner", "boss"],
                "urgency_indicators": ["asap", "immediately", "urgent", "emergency",
                                     "time sensitive", "deadline", "expires"]
            },
            "phishing_indicators": {
                "suspicious_urls": ["bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly"],
                "credential_harvest": ["verify account", "confirm identity", "login required",
                                     "update password", "security alert", "account locked"],
                "fear_tactics": ["suspended", "expired", "unauthorized access", 
                               "security breach", "virus detected", "compromised"]
            },
            "spam_indicators": {
                "promotional": ["free", "win", "prize", "lottery", "congratulations",
                              "gift", "bonus", "discount", "sale"],
                "financial": ["make money", "earn cash", "investment opportunity",
                            "guaranteed income", "work from home", "get rich"],
                "urgency": ["act now", "limited time", "expires today", "hurry",
                          "don't wait", "immediate action"]
            },
            "malware_indicators": {
                "suspicious_attachments": [".exe", ".scr", ".bat", ".com", ".pif", 
                                         ".zip", ".rar"],
                "social_engineering": ["download", "install", "run this", "execute",
                                     "double click", "extract"]
            }
        }

    def comprehensive_analysis(self, email_content: str) -> Dict:
        """Perform comprehensive email security analysis"""
        # Parse email
        email_msg = message_from_string(email_content)

        # Extract components
        headers = dict(email_msg.items())
        subject = headers.get('Subject', '')
        body = self._extract_email_body(email_msg)
        full_text = f"{subject} {body}"

        # Perform all analyses
        results = {
            "timestamp": datetime.now().isoformat(),
            "header_analysis": self.analyze_email_headers(email_msg),
            "spam_detection": self.detect_spam_ml(full_text),
            "spoofing_detection": self.detect_spoofing_patterns(email_msg),
            "email_metadata": {
                "from": headers.get('From', ''),
                "to": headers.get('To', ''),
                "subject": subject,
                "date": headers.get('Date', ''),
                "message_id": headers.get('Message-ID', ''),
                "body_length": len(body),
                "has_attachments": email_msg.is_multipart()
            }
        }

        # Calculate overall threat score and recommendations
        threat_score = self._calculate_threat_score(results)
        results["overall_threat_score"] = threat_score
        results["threat_level"] = self._get_threat_level(threat_score)
        results["recommendations"] = self._generate_recommendations(results)

        return results

    def analyze_email_headers(self, email_msg: EmailMessage) -> dict:
        """Comprehensive email header analysis"""
        analysis = {
            "authentication": {},
            "routing": [],
            "suspicious_indicators": [],
            "security_score": 100,
            "risk_factors": []
        }

        # Extract key headers
        headers = dict(email_msg.items())

        # Analyze authentication headers
        analysis["authentication"]["spf"] = self._check_spf_header(headers)
        analysis["authentication"]["dkim"] = self._check_dkim_header(headers)
        analysis["authentication"]["dmarc"] = self._check_dmarc_header(headers)

        # Analyze routing path
        received_headers = email_msg.get_all('Received') or []
        for received in received_headers:
            analysis["routing"].append(self._parse_received_header(received))

        # Check for suspicious indicators
        analysis["suspicious_indicators"] = self._detect_header_anomalies(headers)
        analysis["risk_factors"] = self._identify_risk_factors(headers)

        # Calculate security score
        analysis["security_score"] = self._calculate_security_score(analysis)

        return analysis

    def _check_spf_header(self, headers: Dict) -> Dict:
        """Check SPF authentication results"""
        auth_results = headers.get('Authentication-Results', '').lower()
        received_spf = headers.get('Received-SPF', '').lower()

        spf_result = {
            "status": "unknown",
            "details": "",
            "pass": False
        }

        if 'spf=pass' in auth_results:
            spf_result["status"] = "pass"
            spf_result["pass"] = True
        elif 'spf=fail' in auth_results:
            spf_result["status"] = "fail"
        elif 'spf=softfail' in auth_results:
            spf_result["status"] = "softfail"
        elif 'spf=neutral' in auth_results:
            spf_result["status"] = "neutral"
        elif received_spf:
            if 'pass' in received_spf:
                spf_result["status"] = "pass"
                spf_result["pass"] = True
            elif 'fail' in received_spf:
                spf_result["status"] = "fail"

        spf_result["details"] = received_spf or auth_results
        return spf_result

    def _check_dkim_header(self, headers: Dict) -> Dict:
        """Check DKIM authentication results"""
        auth_results = headers.get('Authentication-Results', '').lower()
        dkim_signature = headers.get('DKIM-Signature', '')

        dkim_result = {
            "status": "unknown",
            "signature_present": bool(dkim_signature),
            "pass": False
        }

        if 'dkim=pass' in auth_results:
            dkim_result["status"] = "pass"
            dkim_result["pass"] = True
        elif 'dkim=fail' in auth_results:
            dkim_result["status"] = "fail"
        elif 'dkim=neutral' in auth_results:
            dkim_result["status"] = "neutral"
        elif 'dkim=temperror' in auth_results:
            dkim_result["status"] = "temperror"

        return dkim_result

    def _check_dmarc_header(self, headers: Dict) -> Dict:
        """Check DMARC authentication results"""
        auth_results = headers.get('Authentication-Results', '').lower()

        dmarc_result = {
            "status": "unknown",
            "policy": "none",
            "pass": False
        }

        if 'dmarc=pass' in auth_results:
            dmarc_result["status"] = "pass"
            dmarc_result["pass"] = True
        elif 'dmarc=fail' in auth_results:
            dmarc_result["status"] = "fail"
        elif 'dmarc=temperror' in auth_results:
            dmarc_result["status"] = "temperror"

        # Extract policy if available
        policy_match = re.search(r'policy\.(\w+)', auth_results)
        if policy_match:
            dmarc_result["policy"] = policy_match.group(1)

        return dmarc_result

    def _parse_received_header(self, received: str) -> Dict:
        """Parse individual Received header for routing analysis"""
        # Extract IP addresses
        ip_pattern = r'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b'
        ips = re.findall(ip_pattern, received)

        # Extract hostnames
        hostname_pattern = r'from\s+([^\s\[\]]+)'
        hostnames = re.findall(hostname_pattern, received, re.IGNORECASE)

        return {
            "raw": received[:100] + "..." if len(received) > 100 else received,
            "ips": ips,
            "hostnames": hostnames,
            "timestamp": self._extract_timestamp(received)
        }

    def _extract_timestamp(self, received: str) -> str:
        """Extract timestamp from Received header"""
        timestamp_pattern = r';\s*(.+?)(?:\s*\(|\s*$)'
        match = re.search(timestamp_pattern, received)
        return match.group(1).strip() if match else ""

    def _detect_header_anomalies(self, headers: Dict) -> List[str]:
        """Detect suspicious indicators in email headers"""
        anomalies = []

        # Check for missing standard headers
        required_headers = ['From', 'To', 'Date', 'Message-ID']
        for header in required_headers:
            if header not in headers:
                anomalies.append(f"Missing required header: {header}")

        # Check for suspicious From/Reply-To mismatch
        from_addr = headers.get('From', '').lower()
        reply_to = headers.get('Reply-To', '').lower()
        if reply_to and reply_to != from_addr:
            from_domain = from_addr.split('@')[-1] if '@' in from_addr else ''
            reply_domain = reply_to.split('@')[-1] if '@' in reply_to else ''
            if from_domain != reply_domain:
                anomalies.append("From/Reply-To domain mismatch")

        return anomalies

    def _identify_risk_factors(self, headers: Dict) -> List[str]:
        """Identify additional risk factors"""
        risk_factors = []

        # Check for suspicious user agents
        user_agent = headers.get('User-Agent', '').lower()
        x_mailer = headers.get('X-Mailer', '').lower()

        suspicious_mailers = ['bulk', 'mass', 'blast', 'campaign']
        if any(term in user_agent or term in x_mailer for term in suspicious_mailers):
            risk_factors.append("Bulk mail software detected")

        return risk_factors

    def _calculate_security_score(self, analysis: Dict) -> int:
        """Calculate overall security score based on analysis results"""
        score = 100

        # Deduct for failed authentication
        if not analysis["authentication"]["spf"]["pass"]:
            score -= 15
        if not analysis["authentication"]["dkim"]["pass"]:
            score -= 15
        if not analysis["authentication"]["dmarc"]["pass"]:
            score -= 20

        # Deduct for suspicious indicators
        score -= len(analysis["suspicious_indicators"]) * 8
        score -= len(analysis["risk_factors"]) * 10

        return max(0, score)

    def detect_spam_ml(self, text: str) -> Dict:
        """Machine learning-based spam detection with enhanced features"""
        if not self.vectorizer or not self.naive_bayes_model:
            return {"error": "Models not initialized"}

        # Feature extraction
        features = self._extract_text_features(text)

        # Vectorize the text
        text_vector = self.vectorizer.transform([text])

        # Get predictions from both models
        nb_prediction = self.naive_bayes_model.predict(text_vector)[0]
        nb_probability = self.naive_bayes_model.predict_proba(text_vector)[0]

        rf_prediction = self.random_forest_model.predict(text_vector.toarray())[0]
        rf_probability = self.random_forest_model.predict_proba(text_vector.toarray())[0]

        # Ensemble prediction with weighted average
        nb_weight = 0.4
        rf_weight = 0.6
        ensemble_prob = (nb_probability[1] * nb_weight + rf_probability[1] * rf_weight)
        ensemble_prediction = 1 if ensemble_prob > 0.5 else 0

        return {
            "is_spam": bool(ensemble_prediction),
            "spam_probability": float(ensemble_prob),
            "confidence": float(max(nb_probability.max(), rf_probability.max())),
            "text_features": features,
            "models": {
                "naive_bayes": {
                    "prediction": bool(nb_prediction), 
                    "spam_prob": float(nb_probability[1]),
                    "confidence": float(nb_probability.max())
                },
                "random_forest": {
                    "prediction": bool(rf_prediction), 
                    "spam_prob": float(rf_probability[1]),
                    "confidence": float(rf_probability.max())
                }
            }
        }

    def _extract_text_features(self, text: str) -> Dict:
        """Extract additional text-based features"""
        text_lower = text.lower()

        features = {
            "length": len(text),
            "word_count": len(text.split()),
            "uppercase_ratio": sum(1 for c in text if c.isupper()) / max(len(text), 1),
            "exclamation_count": text.count('!'),
            "question_count": text.count('?'),
            "url_count": len(re.findall(r'http[s]?://(?:[a-zA-Z]|[0-9]|[$-_@.&+])+', text)),
            "email_count": len(re.findall(r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b', text)),
            "currency_symbols": sum(text.count(symbol) for symbol in ['$', '€', '£', '₹']),
            "suspicious_keywords": sum(1 for keyword in ['free', 'urgent', 'click', 'now', 'limited'] if keyword in text_lower)
        }

        return features

    def detect_spoofing_patterns(self, email_msg: EmailMessage) -> Dict:
        """Enhanced spoofing detection with multiple pattern analysis"""
        spoofing_indicators = {
            "display_name_spoofing": False,
            "domain_spoofing": False,
            "ceo_fraud_indicators": [],
            "phishing_indicators": [],
            "malware_indicators": [],
            "social_engineering_score": 0,
            "risk_level": "low"
        }

        headers = dict(email_msg.items())
        from_header = headers.get('From', '')
        subject = headers.get('Subject', '').lower()
        body = self._extract_email_body(email_msg).lower()
        full_text = f"{subject} {body}"

        # Enhanced display name analysis
        spoofing_indicators["display_name_spoofing"] = self._check_display_name_spoofing(from_header)

        # CEO fraud pattern detection
        ceo_indicators = self._detect_ceo_fraud_patterns(full_text, from_header)
        spoofing_indicators["ceo_fraud_indicators"] = ceo_indicators

        # Phishing pattern detection
        phishing_indicators = self._detect_phishing_patterns(full_text)
        spoofing_indicators["phishing_indicators"] = phishing_indicators

        # Malware indicators
        malware_indicators = self._detect_malware_indicators(email_msg, full_text)
        spoofing_indicators["malware_indicators"] = malware_indicators

        # Calculate social engineering score
        social_score = self._calculate_social_engineering_score(
            ceo_indicators, phishing_indicators, malware_indicators, full_text
        )
        spoofing_indicators["social_engineering_score"] = social_score

        # Calculate overall risk level
        risk_score = 0
        if spoofing_indicators["display_name_spoofing"]:
            risk_score += 25
        risk_score += len(ceo_indicators) * 8
        risk_score += len(phishing_indicators) * 6
        risk_score += len(malware_indicators) * 12
        risk_score += social_score

        if risk_score >= 60:
            spoofing_indicators["risk_level"] = "critical"
        elif risk_score >= 40:
            spoofing_indicators["risk_level"] = "high"
        elif risk_score >= 20:
            spoofing_indicators["risk_level"] = "medium"

        return spoofing_indicators

    def _check_display_name_spoofing(self, from_header: str) -> bool:
        """Check for display name spoofing patterns"""
        if '<' not in from_header or '>' not in from_header:
            return False

        display_name = from_header.split('<')[0].strip().strip('"')
        email_part = from_header.split('<')[1].split('>')[0].strip()

        # Check for executive impersonation
        executive_titles = ['ceo', 'president', 'director', 'executive', 'manager', 
                           'admin', 'support', 'security', 'it', 'finance']

        display_lower = display_name.lower()
        return any(title in display_lower for title in executive_titles)

    def _detect_ceo_fraud_patterns(self, text: str, from_header: str) -> List[str]:
        """Detect CEO fraud patterns"""
        indicators = []

        # Check for urgency keywords
        for keyword in self.detection_rules["ceo_fraud"]["urgency_indicators"]:
            if keyword in text:
                indicators.append(f"urgency: {keyword}")

        # Check for financial request keywords
        financial_keywords = ["wire transfer", "payment", "invoice", "bank", "account", 
                             "money", "funds", "transaction"]
        for keyword in financial_keywords:
            if keyword in text:
                indicators.append(f"financial: {keyword}")

        # Check for authority keywords
        for keyword in self.detection_rules["ceo_fraud"]["keywords"]:
            if keyword in text:
                indicators.append(f"authority: {keyword}")

        return indicators

    def _detect_phishing_patterns(self, text: str) -> List[str]:
        """Detect phishing patterns"""
        indicators = []

        # Credential harvesting indicators
        for indicator in self.detection_rules["phishing_indicators"]["credential_harvest"]:
            if indicator in text:
                indicators.append(f"credential_harvest: {indicator}")

        # Fear tactics
        for tactic in self.detection_rules["phishing_indicators"]["fear_tactics"]:
            if tactic in text:
                indicators.append(f"fear_tactic: {tactic}")

        # Suspicious URL patterns
        urls = re.findall(r'http[s]?://(?:[a-zA-Z]|[0-9]|[$-_@.&+])+', text)
        for url in urls:
            for suspicious_domain in self.detection_rules["phishing_indicators"]["suspicious_urls"]:
                if suspicious_domain in url:
                    indicators.append(f"suspicious_url: {suspicious_domain}")

        return indicators

    def _detect_malware_indicators(self, email_msg: EmailMessage, text: str) -> List[str]:
        """Detect malware indicators"""
        indicators = []

        # Check attachments
        if email_msg.is_multipart():
            for part in email_msg.walk():
                filename = part.get_filename()
                if filename:
                    file_ext = filename.lower().split('.')[-1] if '.' in filename else ''
                    if f".{file_ext}" in self.detection_rules["malware_indicators"]["suspicious_attachments"]:
                        indicators.append(f"suspicious_attachment: .{file_ext}")

        # Social engineering keywords for malware
        for keyword in self.detection_rules["malware_indicators"]["social_engineering"]:
            if keyword in text:
                indicators.append(f"social_engineering: {keyword}")

        return indicators

    def _calculate_social_engineering_score(self, ceo_indicators: List, phishing_indicators: List, 
                                          malware_indicators: List, text: str) -> int:
        """Calculate social engineering manipulation score"""
        score = 0

        # Base scores for different indicator types
        score += len(ceo_indicators) * 5
        score += len(phishing_indicators) * 3
        score += len(malware_indicators) * 7

        # Additional psychological manipulation indicators
        manipulation_patterns = [
            "limited time", "act now", "don't tell", "confidential", 
            "secret", "exclusive", "selected", "winner"
        ]

        for pattern in manipulation_patterns:
            if pattern in text:
                score += 4

        return min(score, 50)  # Cap at 50

    def _extract_email_body(self, email_msg: EmailMessage) -> str:
        """Extract email body text"""
        body = ""
        if email_msg.is_multipart():
            for part in email_msg.walk():
                if part.get_content_type() == "text/plain":
                    try:
                        payload = part.get_payload(decode=True)
                        if payload:
                            body += payload.decode('utf-8', errors='ignore')
                    except:
                        continue
        else:
            try:
                payload = email_msg.get_payload(decode=True)
                if payload:
                    body = payload.decode('utf-8', errors='ignore')
            except:
                body = str(email_msg.get_payload())
        return body

    def _calculate_threat_score(self, results: Dict) -> int:
        """Calculate comprehensive threat score"""
        score = 0

        # Header analysis (0-30 points)
        security_score = results["header_analysis"]["security_score"]
        score += (100 - security_score) * 0.3

        # Spam detection (0-25 points)
        if results["spam_detection"]["is_spam"]:
            score += results["spam_detection"]["spam_probability"] * 25

        # Spoofing detection (0-35 points)
        spoofing = results["spoofing_detection"]
        if spoofing["display_name_spoofing"]:
            score += 12
        score += len(spoofing["ceo_fraud_indicators"]) * 4
        score += len(spoofing["phishing_indicators"]) * 3
        score += len(spoofing["malware_indicators"]) * 6

        # Social engineering score (0-10 points)
        score += spoofing["social_engineering_score"] * 0.2

        return min(100, int(score))

    def _get_threat_level(self, threat_score: int) -> str:
        """Convert threat score to human-readable level"""
        if threat_score >= 80:
            return "CRITICAL"
        elif threat_score >= 60:
            return "HIGH"
        elif threat_score >= 40:
            return "MEDIUM"
        elif threat_score >= 20:
            return "LOW"
        else:
            return "MINIMAL"

    def _generate_recommendations(self, results: Dict) -> List[str]:
        """Generate security recommendations based on analysis"""
        recommendations = []

        # Authentication recommendations
        auth = results["header_analysis"]["authentication"]
        if not auth["spf"]["pass"]:
            recommendations.append("Verify sender's SPF record - email may be spoofed")
        if not auth["dkim"]["pass"]:
            recommendations.append("DKIM signature validation failed - message integrity compromised")
        if not auth["dmarc"]["pass"]:
            recommendations.append("DMARC authentication failed - high spoofing risk")

        # Spam recommendations
        if results["spam_detection"]["is_spam"]:
            prob = results["spam_detection"]["spam_probability"]
            if prob > 0.8:
                recommendations.append("High probability spam - recommend blocking")
            else:
                recommendations.append("Moderate spam risk - review content carefully")

        # Spoofing recommendations
        spoofing = results["spoofing_detection"]
        if spoofing["risk_level"] in ["high", "critical"]:
            recommendations.append("High spoofing risk detected - verify sender through alternate channel")
        if spoofing["ceo_fraud_indicators"]:
            recommendations.append("CEO fraud indicators detected - verify any financial requests")
        if spoofing["phishing_indicators"]:
            recommendations.append("Phishing patterns detected - do not click links or provide credentials")
        if spoofing["malware_indicators"]:
            recommendations.append("Malware indicators detected - scan attachments before opening")

        # General recommendations
        threat_level = results["threat_level"]
        if threat_level == "CRITICAL":
            recommendations.append("CRITICAL THREAT: Quarantine immediately and notify security team")
        elif threat_level == "HIGH":
            recommendations.append("HIGH RISK: Exercise extreme caution and verify sender")

        return recommendations if recommendations else ["Email appears legitimate - standard caution advised"]

if __name__ == "__main__":
    # Quick test
    analyzer = EmailSecurityAnalyzer()
    print("✅ Email Security Analyzer initialized successfully!")
