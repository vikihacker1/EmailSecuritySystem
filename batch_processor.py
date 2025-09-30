#!/usr/bin/env python3
"""
Email Security Batch Processor
Process multiple emails in batch mode
"""

import os
import json
import glob
import argparse
from pathlib import Path
from datetime import datetime
from typing import List, Dict
import pandas as pd

# Import the main analyzer
from email_security_analyzer import EmailSecurityAnalyzer

class EmailBatchProcessor:
    """Batch email processing utility"""

    def __init__(self, output_dir: str = "analysis_results"):
        self.analyzer = EmailSecurityAnalyzer()
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(exist_ok=True)

    def process_directory(self, input_dir: str, file_pattern: str = "*.txt") -> List[Dict]:
        """Process all email files in a directory"""
        input_path = Path(input_dir)
        if not input_path.exists():
            raise FileNotFoundError(f"Directory not found: {input_dir}")

        # Find all matching files
        email_files = list(input_path.glob(file_pattern))
        print(f"📁 Found {len(email_files)} email files to process")

        results = []

        for file_path in email_files:
            print(f"🔍 Processing: {file_path.name}")

            try:
                # Read email content
                with open(file_path, 'r', encoding='utf-8') as f:
                    email_content = f.read()

                # Analyze email
                analysis = self.analyzer.comprehensive_analysis(email_content)

                # Add file information
                analysis['source_file'] = str(file_path)
                analysis['file_name'] = file_path.name

                results.append(analysis)

                # Log result
                threat_level = analysis['threat_level']
                threat_score = analysis['overall_threat_score']
                print(f"   📊 Result: {threat_level} (Score: {threat_score}/100)")

            except Exception as e:
                print(f"   ❌ Error processing {file_path.name}: {str(e)}")
                continue

        return results

    def generate_summary_report(self, results: List[Dict]) -> Dict:
        """Generate summary statistics from batch results"""
        if not results:
            return {}

        # Extract key metrics
        threat_levels = [r['threat_level'] for r in results]
        threat_scores = [r['overall_threat_score'] for r in results]
        spam_count = sum(1 for r in results if r['spam_detection']['is_spam'])

        # Authentication statistics
        spf_pass = sum(1 for r in results if r['header_analysis']['authentication']['spf']['pass'])
        dkim_pass = sum(1 for r in results if r['header_analysis']['authentication']['dkim']['pass'])
        dmarc_pass = sum(1 for r in results if r['header_analysis']['authentication']['dmarc']['pass'])

        # Threat category counts
        threat_counts = {}
        for level in ['MINIMAL', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL']:
            threat_counts[level] = threat_levels.count(level)

        summary = {
            'total_emails': len(results),
            'spam_detected': spam_count,
            'spam_percentage': (spam_count / len(results)) * 100,
            'average_threat_score': sum(threat_scores) / len(results),
            'max_threat_score': max(threat_scores),
            'min_threat_score': min(threat_scores),
            'threat_level_distribution': threat_counts,
            'authentication_stats': {
                'spf_pass_rate': (spf_pass / len(results)) * 100,
                'dkim_pass_rate': (dkim_pass / len(results)) * 100,
                'dmarc_pass_rate': (dmarc_pass / len(results)) * 100
            },
            'high_risk_emails': [
                r['file_name'] for r in results 
                if r['threat_level'] in ['HIGH', 'CRITICAL']
            ]
        }

        return summary

    def save_results(self, results: List[Dict], summary: Dict, 
                    output_prefix: str = "batch_analysis") -> None:
        """Save results to files"""
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")

        # Save detailed results as JSON
        results_file = self.output_dir / f"{output_prefix}_{timestamp}_detailed.json"
        with open(results_file, 'w') as f:
            json.dump(results, f, indent=2, default=str)

        # Save summary report
        summary_file = self.output_dir / f"{output_prefix}_{timestamp}_summary.json"
        with open(summary_file, 'w') as f:
            json.dump(summary, f, indent=2, default=str)

        # Create CSV for easy analysis
        csv_data = []
        for result in results:
            csv_row = {
                'file_name': result['file_name'],
                'threat_level': result['threat_level'],
                'threat_score': result['overall_threat_score'],
                'spam_detected': result['spam_detection']['is_spam'],
                'spam_probability': result['spam_detection']['spam_probability'],
                'spf_status': result['header_analysis']['authentication']['spf']['status'],
                'dkim_status': result['header_analysis']['authentication']['dkim']['status'],
                'dmarc_status': result['header_analysis']['authentication']['dmarc']['status'],
                'ceo_fraud_indicators': len(result['spoofing_detection']['ceo_fraud_indicators']),
                'phishing_indicators': len(result['spoofing_detection']['phishing_indicators']),
                'recommendations': '; '.join(result['recommendations'][:3])
            }
            csv_data.append(csv_row)

        df = pd.DataFrame(csv_data)
        csv_file = self.output_dir / f"{output_prefix}_{timestamp}_summary.csv"
        df.to_csv(csv_file, index=False)

        print(f"\n💾 Results saved:")
        print(f"   📋 Detailed: {results_file}")
        print(f"   📊 Summary: {summary_file}")
        print(f"   📈 CSV: {csv_file}")

    def print_summary(self, summary: Dict) -> None:
        """Print summary report to console"""
        print("\n" + "="*60)
        print("📊 BATCH ANALYSIS SUMMARY REPORT")
        print("="*60)

        print(f"📧 Total Emails Processed: {summary['total_emails']}")
        print(f"🚨 Spam Detected: {summary['spam_detected']} ({summary['spam_percentage']:.1f}%)")
        print(f"📊 Average Threat Score: {summary['average_threat_score']:.1f}/100")
        print(f"⚠️  Highest Threat Score: {summary['max_threat_score']}/100")

        print(f"\n🛡️  AUTHENTICATION RATES:")
        auth = summary['authentication_stats']
        print(f"   SPF Pass Rate: {auth['spf_pass_rate']:.1f}%")
        print(f"   DKIM Pass Rate: {auth['dkim_pass_rate']:.1f}%")
        print(f"   DMARC Pass Rate: {auth['dmarc_pass_rate']:.1f}%")

        print(f"\n🎯 THREAT LEVEL DISTRIBUTION:")
        for level, count in summary['threat_level_distribution'].items():
            if count > 0:
                percentage = (count / summary['total_emails']) * 100
                print(f"   {level}: {count} ({percentage:.1f}%)")

        if summary['high_risk_emails']:
            print(f"\n🚨 HIGH RISK EMAILS:")
            for email in summary['high_risk_emails'][:10]:  # Show first 10
                print(f"   • {email}")
            if len(summary['high_risk_emails']) > 10:
                print(f"   ... and {len(summary['high_risk_emails']) - 10} more")

def main():
    parser = argparse.ArgumentParser(description='Email Security Batch Processor')
    parser.add_argument('input_dir', help='Directory containing email files')
    parser.add_argument('--pattern', default='*.txt', help='File pattern to match (default: *.txt)')
    parser.add_argument('--output-dir', default='analysis_results', help='Output directory')
    parser.add_argument('--prefix', default='batch_analysis', help='Output file prefix')

    args = parser.parse_args()

    print("🛡️ Email Security Batch Processor")
    print("=" * 40)

    try:
        # Initialize processor
        processor = EmailBatchProcessor(args.output_dir)

        # Process emails
        results = processor.process_directory(args.input_dir, args.pattern)

        if not results:
            print("❌ No emails processed successfully")
            return

        # Generate summary
        summary = processor.generate_summary_report(results)

        # Save results
        processor.save_results(results, summary, args.prefix)

        # Print summary
        processor.print_summary(summary)

    except Exception as e:
        print(f"❌ Error: {str(e)}")

if __name__ == "__main__":
    main()
