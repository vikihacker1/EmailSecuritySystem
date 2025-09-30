#!/usr/bin/env python3
"""
Email Security System Launcher
Quick access to all system components
"""

import sys
import os
from pathlib import Path

# Add current directory to path
sys.path.append(str(Path(__file__).parent))

def main():
    print("🛡️ Email Security & Spam Detection System")
    print("=" * 45)
    print("1. 🖥️  Start CLI Interface")
    print("2. 🌐 Open Web Interface")
    print("3. 🧪 Run Demo Analysis")
    print("4. 📊 Batch Process Emails")
    print("5. ❓ Help & Documentation")
    print("6. 🚪 Exit")

    while True:
        try:
            choice = input("\nSelect option (1-6): ").strip()

            if choice == '1':
                from cli_interface import EmailSecurityCLI
                cli = EmailSecurityCLI()
                cli.run_interactive_mode()
                break

            elif choice == '2':
                web_path = Path("web_interface/index.html")
                if web_path.exists():
                    print(f"🌐 Open this file in your browser:")
                    print(f"   {web_path.absolute()}")
                    print(f"\nOr double-click the index.html file in the web_interface folder")
                else:
                    print("❌ Web interface files not found")

            elif choice == '3':
                from cli_interface import EmailSecurityCLI
                cli = EmailSecurityCLI()
                cli._run_demo()

            elif choice == '4':
                print("📊 Batch processor usage:")
                print("   python batch_processor.py <directory> [options]")
                print("   Example: python batch_processor.py sample_emails/")

            elif choice == '5':
                print("📚 Documentation files:")
                print("   📄 README.md - Complete installation guide")
                print("   📁 documentation/ - Technical details and examples")
                print("   📁 sample_emails/ - Test email samples")

            elif choice == '6':
                print("👋 Goodbye!")
                break

            else:
                print("❓ Invalid choice. Please select 1-6.")

        except KeyboardInterrupt:
            print("\n👋 Goodbye!")
            break
        except Exception as e:
            print(f"❌ Error: {str(e)}")

if __name__ == "__main__":
    main()
