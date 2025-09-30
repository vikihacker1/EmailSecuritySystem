#!/usr/bin/env python3
"""
Email Security System - Command Line Interface
Interactive CLI for email security analysis
"""

import argparse
import sys
import json
from datetime import datetime
from email_security_analyzer import EmailSecurityAnalyzer

class EmailSecurityCLI:
    """Command Line Interface for Email Security Analyzer"""

    def __init__(self):
        self.analyzer = EmailSecurityAnalyzer()

    def analyze_file(self, filepath: str, output_format: str = 'detailed') -> None:
        """Analyze email from file"""
        try:
            with open(filepath, 'r', encoding='utf-8') as file:
                email_content = file.read()

            print(f"🔍 Analyzing email from: {filepath}")
            results = self.analyzer.comprehensive_analysis(email_content)

            if output_format.lower() == 'json':
                self._output_json(results)
            else:
                self._output_detailed(results)

        except FileNotFoundError:
            print(f"❌ Error: File '{filepath}' not found")
        except Exception as e:
            print(f"❌ Error analyzing file: {str(e)}")

    def analyze_text(self, email_content: str, output_format: str = 'detailed') -> None:
        """Analyze email from text input"""
        print("🔍 Analyzing email content...")
        results = self.analyzer.comprehensive_analysis(email_content)

        if output_format.lower() == 'json':
            self._output_json(results)
        else:
            self._output_detailed(results)

    def _output_json(self, results: dict) -> None:
        """Output results in JSON format"""
        print(json.dumps(results, indent=2, default=str))

    def _output_detailed(self, results: dict) -> None:
        """Output results in detailed human-readable format"""
        print("\n" + "="*70)
        print("📧 EMAIL SECURITY ANALYSIS REPORT")
        print("="*70)

        # Header information
        metadata = results['email_metadata']
        print(f"📅 Analysis Time: {results['timestamp']}")
        print(f"📤 From: {metadata['from']}")
        print(f"📥 To: {metadata['to']}")
        print(f"📋 Subject: {metadata['subject']}")

        # Threat Assessment
        threat_level = results['threat_level']
        threat_score = results['overall_threat_score']

        threat_colors = {
            'MINIMAL': '🟢',
            'LOW': '🟡', 
            'MEDIUM': '🟠',
            'HIGH': '🔴',
            'CRITICAL': '🚨'
        }

        print(f"\n🎯 THREAT ASSESSMENT")
        print(f"{threat_colors.get(threat_level, '⚪')} Threat Level: {threat_level}")
        print(f"📊 Threat Score: {threat_score}/100")

        # Security Scores
        header_analysis = results['header_analysis']
        print(f"\n🛡️  SECURITY STATUS")
        print(f"🔒 Security Score: {header_analysis['security_score']}/100")

        auth = header_analysis['authentication']
        print(f"📧 SPF: {auth['spf']['status'].upper()}")
        print(f"🔐 DKIM: {auth['dkim']['status'].upper()}")
        print(f"🛡️  DMARC: {auth['dmarc']['status'].upper()}")

        # Spam Detection
        spam_info = results['spam_detection']
        spam_status = "SPAM DETECTED" if spam_info['is_spam'] else "NOT SPAM"
        print(f"\n📬 SPAM ANALYSIS")
        print(f"🎯 Status: {spam_status}")
        print(f"📈 Probability: {spam_info['spam_probability']:.1%}")

        # Spoofing Detection
        spoofing = results['spoofing_detection']
        print(f"\n🕵️  SPOOFING ANALYSIS")
        print(f"⚠️  Risk Level: {spoofing['risk_level'].upper()}")

        if spoofing['ceo_fraud_indicators']:
            print(f"💼 CEO Fraud Indicators: {len(spoofing['ceo_fraud_indicators'])}")
        if spoofing['phishing_indicators']:
            print(f"🎣 Phishing Indicators: {len(spoofing['phishing_indicators'])}")
        if spoofing['malware_indicators']:
            print(f"🦠 Malware Indicators: {len(spoofing['malware_indicators'])}")

        # Recommendations
        print(f"\n💡 RECOMMENDATIONS")
        for i, recommendation in enumerate(results['recommendations'], 1):
            print(f"{i:2d}. {recommendation}")

        print("="*70)

    def run_interactive_mode(self):
        """Run interactive CLI mode"""
        print("🔐 Email Security Analyzer - Interactive Mode")
        print("Enter 'help' for commands, 'quit' to exit\n")

        while True:
            try:
                command = input("📧 Email-Sec> ").strip().lower()

                if command in ['quit', 'exit']:
                    print("👋 Goodbye!")
                    break
                elif command == 'help':
                    self._show_help()
                elif command == 'demo':
                    self._run_demo()
                elif command.startswith('analyze '):
                    filepath = command[8:].strip()
                    self.analyze_file(filepath)
                elif command == 'paste':
                    print("📝 Paste your email content (Ctrl+D when finished):")
                    lines = []
                    try:
                        while True:
                            line = input()
                            lines.append(line)
                    except EOFError:
                        email_content = '\n'.join(lines)
                        if email_content.strip():
                            self.analyze_text(email_content)
                        else:
                            print("❌ No content provided")
                else:
                    print("❓ Unknown command. Type 'help' for available commands.")

            except KeyboardInterrupt:
                print("\n👋 Goodbye!")
                break
            except Exception as e:
                print(f"❌ Error: {str(e)}")

    def _show_help(self):
        """Show help information"""
        help_text = """
📚 AVAILABLE COMMANDS:

  analyze <file>  - Analyze email from file
  paste          - Paste email content for analysis
  demo           - Run demonstration with sample emails
  help           - Show this help message
  quit/exit      - Exit the program

📖 EXAMPLES:
  analyze sample_emails/ceo_fraud.txt
  paste (then paste email and press Ctrl+D)
  demo
        """
        print(help_text)

    def _run_demo(self):
        """Run demonstration mode"""
        print("🎮 Running demonstration...")

        # Demo with built-in sample
        demo_email = """From: "Urgent CEO" <ceo@fake-company.net>
Subject: URGENT - Wire Transfer Required
Reply-To: different@suspicious.com

URGENT: Need immediate wire transfer of $50,000.
This is confidential. Do not discuss with anyone.
Time sensitive - board meeting approval required."""

        print("\n🧪 Analyzing suspicious CEO fraud email...")
        self.analyze_text(demo_email)

def main():
    """Main CLI entry point"""
    parser = argparse.ArgumentParser(description='Email Security Analyzer CLI')
    parser.add_argument('--file', help='Analyze email from file')
    parser.add_argument('--format', choices=['detailed', 'json'], default='detailed', help='Output format')
    parser.add_argument('--interactive', '-i', action='store_true', help='Start interactive mode')

    args = parser.parse_args()

    cli = EmailSecurityCLI()

    if args.file:
        cli.analyze_file(args.file, args.format)
    elif args.interactive or len(sys.argv) == 1:
        cli.run_interactive_mode()
    else:
        parser.print_help()

if __name__ == "__main__":
    main()
