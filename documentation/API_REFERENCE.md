# API Reference - Email Security System

## EmailSecurityAnalyzer Class

### Methods

#### `__init__()`
Initialize analyzer with trained models and detection rules.

#### `comprehensive_analysis(email_content: str) -> Dict`
Perform complete email security analysis.
- **Parameters**: email_content (str) - Raw email content
- **Returns**: Dictionary with analysis results

#### `analyze_email_headers(email_msg: EmailMessage) -> Dict`
Analyze email headers for authentication and anomalies.

#### `detect_spam_ml(text: str) -> Dict` 
Machine learning-based spam detection.

#### `detect_spoofing_patterns(email_msg: EmailMessage) -> Dict`
Detect spoofing and social engineering patterns.

## CLI Interface Commands
- `analyze <file>` - Analyze email from file
- `paste` - Analyze pasted content
- `demo` - Run demonstration
- `help` - Show commands
- `quit` - Exit program
