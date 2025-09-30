#!/usr/bin/env python3
"""
Email Security and Spam Detection System
Setup and Installation Script
"""

import sys
import subprocess
import pkg_resources
from pathlib import Path

class EmailSecuritySetup:
    """Setup and configuration for Email Security System"""

    def __init__(self):
        self.project_dir = Path(__file__).parent
        self.required_packages = [
            'scikit-learn>=1.0.0',
            'pandas>=1.3.0', 
            'numpy>=1.21.0'
        ]

    def check_python_version(self):
        """Check Python version compatibility"""
        if sys.version_info < (3, 8):
            print("❌ Error: Python 3.8 or higher is required")
            print(f"   Current version: {sys.version}")
            sys.exit(1)
        print(f"✅ Python version: {sys.version}")

    def install_dependencies(self):
        """Install required packages"""
        print("📦 Installing dependencies...")

        for package in self.required_packages:
            try:
                pkg_name = package.split('>=')[0]
                pkg_resources.get_distribution(pkg_name)
                print(f"✅ {pkg_name} already installed")
            except pkg_resources.DistributionNotFound:
                print(f"📥 Installing {package}...")
                try:
                    subprocess.check_call([
                        sys.executable, "-m", "pip", "install", package
                    ])
                    print(f"✅ {package} installed successfully")
                except subprocess.CalledProcessError as e:
                    print(f"❌ Failed to install {package}: {e}")
                    return False
        return True

    def verify_installation(self):
        """Verify all components are working"""
        print("🔍 Verifying installation...")

        try:
            # Test imports
            import sklearn
            import pandas
            import numpy
            print("✅ All dependencies imported successfully")

            # Test analyzer initialization
            sys.path.append(str(self.project_dir))
            from email_security_analyzer import EmailSecurityAnalyzer

            analyzer = EmailSecurityAnalyzer()
            print("✅ Email Security Analyzer initialized")

            # Run basic test
            test_email = """From: test@example.com
To: user@company.com
Subject: Test Email

This is a test email for verification."""

            results = analyzer.comprehensive_analysis(test_email)
            print(f"✅ Test analysis completed - Threat Level: {results['threat_level']}")

        except Exception as e:
            print(f"❌ Verification failed: {str(e)}")
            return False

        return True

    def setup(self):
        """Main setup process"""
        print("🛡️ Email Security & Spam Detection System Setup")
        print("=" * 50)

        self.check_python_version()

        if not self.install_dependencies():
            print("\n❌ Setup failed during dependency installation.")
            return

        if self.verify_installation():
            print("\n🎉 Setup completed successfully!")
            print("\n🚀 Quick Start Options:")
            print("   📧 python launcher.py           # System launcher")
            print("   🖥️  python cli_interface.py      # CLI interface") 
            print("   🌐 Open web_interface/index.html # Web interface")
            print("   📊 python batch_processor.py sample_emails/  # Batch processing")
            print("\n📚 Documentation:")
            print("   📄 README.md - Complete usage guide")
            print("   📁 documentation/ - Technical details")
            print("   📁 sample_emails/ - Test samples")
        else:
            print("\n❌ Setup completed with errors. Please check the error messages above.")

if __name__ == "__main__":
    setup = EmailSecuritySetup()
    setup.setup()
