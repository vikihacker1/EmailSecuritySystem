# Usage Examples - Email Security System

## Basic Python Usage

```python
from email_security_analyzer import EmailSecurityAnalyzer

# Initialize
analyzer = EmailSecurityAnalyzer()

# Analyze email
results = analyzer.comprehensive_analysis(email_content)
print(f"Threat Level: {results['threat_level']}")
```

## Command Line Usage

```bash
# Interactive mode
python cli_interface.py

# Analyze file
python cli_interface.py --file email.txt

# Batch processing
python batch_processor.py sample_emails/
```

## Integration Examples

### Flask API
```python
from flask import Flask, request, jsonify
app = Flask(__name__)
analyzer = EmailSecurityAnalyzer()

@app.route('/analyze', methods=['POST'])
def analyze():
    results = analyzer.comprehensive_analysis(request.json['email'])
    return jsonify(results)
```

### Email Gateway Filter
```python
def email_filter(email_content):
    results = analyzer.comprehensive_analysis(email_content)
    if results['overall_threat_score'] > 80:
        return 'QUARANTINE'
    return 'ALLOW'
```
