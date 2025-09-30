// Sample email data
const sampleEmails = {
    legitimate: `From: "John Smith" <john.smith@acme-corp.com>
To: team@company.com
Date: Mon, 29 Sep 2025 10:30:00 +0000
Subject: Q3 Budget Review Meeting
Message-ID: <20250929103000.12345@acme-corp.com>
Authentication-Results: mx.google.com; dkim=pass; spf=pass; dmarc=pass

Hi Team,

I hope this email finds you well. I wanted to schedule our quarterly budget review meeting for next week.

Please review the attached financial reports and come prepared to discuss:
- Q3 performance metrics
- Budget allocations for Q4  
- Resource planning for next year

The meeting is scheduled for Thursday, October 3rd at 2:00 PM in Conference Room A.

Best regards,
John Smith
Finance Director`,

    ceo_fraud: `From: "CEO Michael Johnson" <ceo@company-mail.net>
To: finance@company.com
Date: Mon, 29 Sep 2025 11:45:00 +0000
Subject: URGENT - Confidential Wire Transfer Required
Message-ID: <urgent123@temp-mail.org>
Reply-To: urgent.request@gmail.com

Dear Finance Team,

I need you to process an urgent and confidential wire transfer immediately. This is for a critical business acquisition that must be completed today.

Please wire $85,000 to the following account:
Account: 1234567890
Bank: International Trust Bank
Routing: 987654321

This is extremely time sensitive and confidential. Do not discuss this with anyone else. I'm currently in a board meeting and cannot take calls.

Please confirm once the transfer is complete.

CEO Michael Johnson`,

    phishing: `From: "Security Team" <security-alert@company-verify.net>
To: employee@company.com
Date: Mon, 29 Sep 2025 09:15:00 +0000
Subject: URGENT: Your account has been compromised
Message-ID: <alert456@suspicious-sender.com>

SECURITY ALERT: Unauthorized Access Detected

Your company email account has been compromised. We detected suspicious login activity from an unknown location.

Your account will be suspended in 24 hours unless you verify your identity immediately.

CLICK HERE TO VERIFY: http://bit.ly/verify-account-now

Please provide the following information to secure your account:
- Username and password
- Employee ID
- Last 4 digits of SSN

Failure to respond within 24 hours will result in permanent account suspension.

Company Security Team
Do not reply to this email`,

    spam: `From: "Amazing Deals" <deals@promotional-offers.biz>
To: customer@email.com
Date: Mon, 29 Sep 2025 08:00:00 +0000
Subject: 🎉 WIN $10,000 CASH! Limited Time Offer!
Message-ID: <promo789@bulk-sender.com>

🎉 CONGRATULATIONS! YOU'VE WON $10,000 CASH! 🎉

You've been selected as our lucky winner in our exclusive promotion!

💰 CLAIM YOUR PRIZE NOW - Limited Time Offer! 💰

Click here to claim your winnings before this offer expires:
>>> CLAIM NOW: http://tinyurl.com/win-cash-now <<<

ACT FAST! This offer expires in 24 hours!

⭐ FREE BONUS GIFT INCLUDED! ⭐
⭐ NO PURCHASE NECESSARY! ⭐  
⭐ GUARANTEED WINNER! ⭐

Don't miss this amazing opportunity to win big!

Promotional Offers Team
Unsubscribe: Click here (if you can find it!)`
};

function loadSample(type) {
    const textarea = document.getElementById('emailContent');
    textarea.value = sampleEmails[type];

    // Add visual feedback
    textarea.style.border = '2px solid #10b981';
    setTimeout(() => {
        textarea.style.border = '1px solid rgba(255, 255, 255, 0.2)';
    }, 1000);
}

function analyzeEmail() {
    const content = document.getElementById('emailContent').value.trim();
    const button = document.getElementById('analyzeBtn');
    const resultsPanel = document.getElementById('resultsPanel');

    if (!content) {
        alert('Please enter email content or load a sample email');
        return;
    }

    // Show loading state
    button.disabled = true;
    button.querySelector('.btn-text').style.display = 'none';
    button.querySelector('.btn-loader').style.display = 'inline';

    // Simulate analysis
    setTimeout(() => {
        const results = simulateAnalysis(content);
        displayResults(results);

        // Reset button
        button.disabled = false;
        button.querySelector('.btn-text').style.display = 'inline';
        button.querySelector('.btn-loader').style.display = 'none';

        // Show results panel
        resultsPanel.style.display = 'block';
        resultsPanel.scrollIntoView({ behavior: 'smooth' });
    }, 2000);
}

function simulateAnalysis(content) {
    // Simplified analysis simulation
    let threatScore = 0;
    let threatLevel = 'MINIMAL';
    let threatIcon = '🟢';

    const contentLower = content.toLowerCase();

    // Check for various threat indicators
    const spamKeywords = ['free', 'win', 'prize', 'congratulations', 'claim', 'urgent', 'limited time'];
    const phishingKeywords = ['verify', 'suspend', 'click here', 'login required', 'confirm identity'];
    const ceoFraudKeywords = ['wire transfer', 'urgent', 'confidential', 'board meeting', 'ceo', 'president'];

    let spamCount = spamKeywords.filter(k => contentLower.includes(k)).length;
    let phishingCount = phishingKeywords.filter(k => contentLower.includes(k)).length;
    let ceoFraudCount = ceoFraudKeywords.filter(k => contentLower.includes(k)).length;

    // Calculate threat score
    threatScore += spamCount * 10;
    threatScore += phishingCount * 15;
    threatScore += ceoFraudCount * 20;

    // Check for authentication headers
    const hasAuth = content.includes('dkim=pass') || content.includes('spf=pass') || content.includes('dmarc=pass');
    if (!hasAuth) threatScore += 20;

    // Check for suspicious domains
    if (contentLower.includes('bit.ly') || contentLower.includes('tinyurl') || contentLower.includes('@gmail.com')) {
        threatScore += 15;
    }

    // Determine threat level
    if (threatScore >= 70) {
        threatLevel = 'CRITICAL';
        threatIcon = '🚨';
    } else if (threatScore >= 50) {
        threatLevel = 'HIGH';
        threatIcon = '🔴';
    } else if (threatScore >= 30) {
        threatLevel = 'MEDIUM';
        threatIcon = '🟠';
    } else if (threatScore >= 15) {
        threatLevel = 'LOW';
        threatIcon = '🟡';
    }

    // Check authentication
    const authResults = {
        spf: content.includes('spf=pass') ? 'PASS' : (content.includes('spf=fail') ? 'FAIL' : 'UNKNOWN'),
        dkim: content.includes('dkim=pass') ? 'PASS' : (content.includes('dkim=fail') ? 'FAIL' : 'UNKNOWN'),
        dmarc: content.includes('dmarc=pass') ? 'PASS' : (content.includes('dmarc=fail') ? 'FAIL' : 'UNKNOWN')
    };

    return {
        threatScore: Math.min(threatScore, 100),
        threatLevel,
        threatIcon,
        authResults,
        isSpam: spamCount > 2,
        spamProbability: Math.min((spamCount / spamKeywords.length) * 100 + Math.random() * 20, 95),
        ceoFraudIndicators: ceoFraudCount,
        phishingIndicators: phishingCount,
        recommendations: generateRecommendations(threatLevel, authResults, spamCount, phishingCount, ceoFraudCount)
    };
}

function generateRecommendations(threatLevel, authResults, spamCount, phishingCount, ceoFraudCount) {
    const recommendations = [];

    if (authResults.spf !== 'PASS') {
        recommendations.push('SPF authentication failed - verify sender legitimacy');
    }
    if (authResults.dkim !== 'PASS') {
        recommendations.push('DKIM signature missing or invalid - message integrity questionable');
    }
    if (authResults.dmarc !== 'PASS') {
        recommendations.push('DMARC policy failure - high risk of spoofing');
    }

    if (spamCount > 2) {
        recommendations.push('High spam probability detected - consider blocking');
    }

    if (phishingCount > 1) {
        recommendations.push('Phishing indicators detected - do not click links or provide credentials');
    }

    if (ceoFraudCount > 2) {
        recommendations.push('CEO fraud patterns detected - verify any financial requests through alternate channels');
    }

    if (threatLevel === 'CRITICAL') {
        recommendations.push('CRITICAL THREAT: Quarantine immediately and notify security team');
    } else if (threatLevel === 'HIGH') {
        recommendations.push('HIGH RISK: Exercise extreme caution and verify sender identity');
    } else if (recommendations.length === 0) {
        recommendations.push('Email appears legitimate - standard security precautions advised');
    }

    return recommendations;
}

function displayResults(results) {
    // Update threat level display
    document.getElementById('threatIcon').textContent = results.threatIcon;
    document.getElementById('threatText').textContent = results.threatLevel;
    document.getElementById('scoreValue').textContent = results.threatScore;

    // Set threat level colors
    const threatElement = document.getElementById('threatText');
    threatElement.className = '';

    switch(results.threatLevel) {
        case 'CRITICAL':
            threatElement.classList.add('critical-threat');
            break;
        case 'HIGH':
            threatElement.classList.add('high-threat');
            break;
        case 'MEDIUM':
            threatElement.classList.add('medium-threat');
            break;
        case 'LOW':
        case 'MINIMAL':
            threatElement.classList.add('low-threat');
            break;
    }

    // Update authentication status
    updateAuthStatus('spfStatus', 'SPF', results.authResults.spf);
    updateAuthStatus('dkimStatus', 'DKIM', results.authResults.dkim);
    updateAuthStatus('dmarcStatus', 'DMARC', results.authResults.dmarc);

    // Update spam results
    const spamStatus = results.isSpam ? 'SPAM DETECTED' : 'NOT SPAM';
    const spamColor = results.isSpam ? '#ef4444' : '#10b981';
    document.getElementById('spamResults').innerHTML = `
        <div style="color: ${spamColor}; font-weight: 600; margin-bottom: 0.5rem;">${spamStatus}</div>
        <div>Probability: ${results.spamProbability.toFixed(1)}%</div>
    `;

    // Update threat indicators
    const indicators = [];
    if (results.ceoFraudIndicators > 0) {
        indicators.push(`💼 CEO Fraud Indicators: ${results.ceoFraudIndicators}`);
    }
    if (results.phishingIndicators > 0) {
        indicators.push(`🎣 Phishing Indicators: ${results.phishingIndicators}`);
    }

    if (indicators.length === 0) {
        indicators.push('✅ No significant threat indicators detected');
    }

    document.getElementById('threatIndicators').innerHTML = indicators
        .map(ind => `<div class="indicator-item">${ind}</div>`)
        .join('');

    // Update recommendations
    document.getElementById('recommendations').innerHTML = results.recommendations
        .map((rec, i) => `<div class="recommendation-item">${i + 1}. ${rec}</div>`)
        .join('');
}

function updateAuthStatus(elementId, name, status) {
    const element = document.getElementById(elementId);
    const statusElement = element.querySelector('.status');

    statusElement.textContent = status;
    statusElement.className = 'status';

    switch(status) {
        case 'PASS':
            statusElement.classList.add('pass');
            break;
        case 'FAIL':
            statusElement.classList.add('fail');
            break;
        default:
            statusElement.classList.add('unknown');
    }
}

// Initialize the application
document.addEventListener('DOMContentLoaded', function() {
    console.log('🛡️ Email Security Analyzer initialized');

    // Add keyboard shortcut for analysis
    document.addEventListener('keydown', function(e) {
        if (e.ctrlKey && e.key === 'Enter') {
            analyzeEmail();
        }
    });
});