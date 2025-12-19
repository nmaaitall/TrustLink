"""
TrustLink - Flask Application for Phishing Detection
"""

from flask import Flask, render_template, request, redirect, url_for, flash, jsonify
import requests
from config import Config
from database import init_db, save_scan, get_all_scans
from ensemble_model import EnsemblePhishingDetector
from nlp_analyzer import ContentAnalyzer
import json
import logging
from datetime import datetime

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

app = Flask(__name__)
app.config.from_object(Config)

# Initialize database
logger.info("Initializing database...")
init_db()

# Load ensemble model
logger.info("Loading Ensemble Model (RF + DL)...")
try:
    ml_detector = EnsemblePhishingDetector()
    logger.info("ML Models loaded successfully")
except Exception as e:
    logger.error(f"Failed to load ML Models: {e}")
    ml_detector = None

# Load content analyzer
logger.info("Loading Content Analyzer (NLP)...")
try:
    content_analyzer = ContentAnalyzer()
    logger.info("NLP Analyzer loaded successfully")
except Exception as e:
    logger.error(f"Failed to load NLP Analyzer: {e}")
    content_analyzer = None

logger.info("All components ready\n")


def check_url_safety(url):
    """
    Check URL safety using multiple detection methods:
    - Google Safe Browsing API
    - Ensemble ML Model (Random Forest + Deep Learning)
    - NLP Content Analysis

    Args:
        url: URL to scan

    Returns:
        dict: Comprehensive scan results
    """
    logger.info(f"Starting scan: {url}")

    results = {
        'google': None,
        'ml': None,
        'nlp': None,
        'final_status': 'safe',
        'final_message': '',
        'risk_score': 0
    }

    # Google Safe Browsing API check
    api_key = Config.GOOGLE_API_KEY
    if api_key and api_key != '':
        logger.info("Checking Google Safe Browsing...")
        api_url = f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={api_key}"

        payload = {
            "client": {
                "clientId": "trustlink",
                "clientVersion": "1.0.0"
            },
            "threatInfo": {
                "threatTypes": [
                    "MALWARE",
                    "SOCIAL_ENGINEERING",
                    "UNWANTED_SOFTWARE",
                    "POTENTIALLY_HARMFUL_APPLICATION"
                ],
                "platformTypes": ["ANY_PLATFORM"],
                "threatEntryTypes": ["URL"],
                "threatEntries": [{"url": url}]
            }
        }

        try:
            response = requests.post(api_url, json=payload, timeout=10)
            if response.status_code == 200:
                result = response.json()
                if 'matches' in result and len(result['matches']) > 0:
                    threat_type = result['matches'][0]['threatType']
                    results['google'] = {'status': 'unsafe', 'threat': threat_type}
                    logger.warning(f"Google: Threat detected - {threat_type}")
                else:
                    results['google'] = {'status': 'safe'}
                    logger.info("Google: Safe")
            else:
                logger.error(f"Google API Error: {response.status_code}")
        except Exception as e:
            logger.error(f"Google API Error: {e}")
    else:
        logger.info("Google API Key not found - skipping check")

    # Ensemble ML Model check
    if ml_detector:
        logger.info("Running ML Model check...")
        try:
            ml_result = ml_detector.predict(url)
            risk_data = ml_detector.calculate_risk_score(url)
            agreement = ml_detector.get_model_agreement(url)

            results['ml'] = {
                'is_phishing': ml_result['is_phishing'],
                'confidence': ml_result['confidence'],
                'risk_score': risk_data['risk_score'],
                'risk_level': risk_data['risk_level'],
                'color': risk_data['color'],
                'rf_confidence': ml_result.get('rf_confidence', 0),
                'dl_confidence': ml_result.get('dl_confidence', 0),
                'models_agree': agreement['agree']
            }

            status = "Phishing" if ml_result['is_phishing'] else "Safe"
            logger.info(f"ML: {status} (confidence: {ml_result['confidence'] * 100:.1f}%)")

        except Exception as e:
            logger.error(f"ML Model Error: {e}")
            results['ml'] = {
                'is_phishing': False,
                'confidence': 0,
                'risk_score': 0,
                'risk_level': 'Unknown',
                'color': 'gray',
                'rf_confidence': 0,
                'dl_confidence': 0,
                'models_agree': False
            }
    else:
        logger.warning("ML Model not available")

    # NLP Content Analysis
    if content_analyzer:
        logger.info("Running NLP Content Analysis...")
        try:
            nlp_result = content_analyzer.analyze_url(url)

            if nlp_result['success']:
                results['nlp'] = {
                    'language': nlp_result['language_name'],
                    'suspicion_score': nlp_result['suspicion_score'],
                    'suspicious_keywords': nlp_result['suspicious_keywords'][:5],
                    'text_length': nlp_result['text_length']
                }
                logger.info(f"NLP: Suspicion score {nlp_result['suspicion_score']}/100")
            else:
                results['nlp'] = {
                    'language': 'N/A',
                    'suspicion_score': 0,
                    'suspicious_keywords': [],
                    'error': nlp_result.get('error', 'Analysis failed')
                }
                logger.warning(f"NLP: {nlp_result.get('error', 'Analysis failed')}")

        except Exception as e:
            logger.error(f"NLP Error: {e}")
            results['nlp'] = {
                'language': 'N/A',
                'suspicion_score': 0,
                'suspicious_keywords': [],
                'error': str(e)
            }
    else:
        logger.warning("NLP Analyzer not available")

    # Calculate final result (ML: 70%, NLP: 30%)
    ml_risk = results['ml']['risk_score'] if results['ml'] else 0
    nlp_risk = results['nlp']['suspicion_score'] if results['nlp'] else 0
    combined_risk = (ml_risk * 0.7) + (nlp_risk * 0.3)
    results['risk_score'] = combined_risk

    # Determine final status
    google_unsafe = results['google'] and results['google']['status'] == 'unsafe'
    ml_unsafe = results['ml'] and results['ml']['is_phishing']
    nlp_suspicious = results['nlp'] and results['nlp']['suspicion_score'] > 50

    if google_unsafe or ml_unsafe or (nlp_suspicious and combined_risk > 60):
        results['final_status'] = 'unsafe'
        reasons = []

        if google_unsafe:
            reasons.append(f"Google: {results['google']['threat']}")
        if ml_unsafe:
            reasons.append(f"AI: {results['ml']['confidence'] * 100:.0f}% confidence")
        if nlp_suspicious:
            reasons.append(f"Content: {nlp_risk:.0f}/100")

        results['final_message'] = "Warning: " + " | ".join(reasons)
        logger.warning(f"Final result: UNSAFE - {results['final_message']}")
    else:
        results['final_status'] = 'safe'
        results['final_message'] = f"Safe (Risk: {combined_risk:.1f}/100)"
        logger.info(f"Final result: SAFE - Risk {combined_risk:.1f}/100")

    return {
        'status': results['final_status'],
        'message': results['final_message'],
        'details': json.dumps(results, ensure_ascii=False),
        'risk_score': combined_risk,
        'risk_level': results['ml']['risk_level'] if results['ml'] else 'Unknown',
        'risk_color': results['ml']['color'] if results['ml'] else 'gray',
        'ml_confidence': results['ml']['confidence'] if results['ml'] else 0,
        'google_status': results['google']['status'] if results['google'] else 'Not checked',
        'ml_status': 'phishing' if ml_unsafe else 'safe',
        'nlp_language': results['nlp']['language'] if results['nlp'] else 'N/A',
        'nlp_suspicion': results['nlp']['suspicion_score'] if results['nlp'] else 0,
        'nlp_keywords': results['nlp']['suspicious_keywords'] if results['nlp'] else [],
        'rf_confidence': results['ml'].get('rf_confidence', 0) if results['ml'] else 0,
        'dl_confidence': results['ml'].get('dl_confidence', 0) if results['ml'] else 0,
        'models_agree': results['ml'].get('models_agree', False) if results['ml'] else False
    }


@app.route('/')
def index():
    """Home page"""
    return render_template('index.html')


@app.route('/scan', methods=['POST'])
def scan():
    """Scan URL for phishing threats"""
    url = request.form.get('url', '').strip()

    if not url:
        flash('Please enter a URL', 'warning')
        return redirect(url_for('index'))

    # Add protocol if missing
    if not url.startswith('http://') and not url.startswith('https://'):
        url = 'http://' + url

    logger.info(f"\n{'=' * 70}")
    logger.info(f"New scan: {url}")
    logger.info(f"Time: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    logger.info(f"{'=' * 70}")

    try:
        result = check_url_safety(url)

        # Save to database
        save_scan(url, result['status'], result.get('details', ''))
        logger.info("Result saved to database")

        return render_template('result.html', url=url, result=result)

    except Exception as e:
        logger.error(f"Scan error: {e}")
        flash(f'An error occurred during scan: {str(e)}', 'danger')
        return redirect(url_for('index'))


@app.route('/history')
def history():
    """View scan history"""
    try:
        scans = get_all_scans()
        return render_template('history.html', scans=scans)
    except Exception as e:
        logger.error(f"Error fetching history: {e}")
        flash('Error loading scan history', 'danger')
        return redirect(url_for('index'))


@app.route('/api/scan', methods=['POST'])
def api_scan():
    """API endpoint for URL scanning"""
    try:
        data = request.get_json()
        url = data.get('url', '').strip()

        if not url:
            return jsonify({'error': 'URL is required'}), 400

        # Add protocol if missing
        if not url.startswith('http://') and not url.startswith('https://'):
            url = 'http://' + url

        # Scan URL
        result = check_url_safety(url)

        # Save to database
        save_scan(url, result['status'], result.get('details', ''))

        return jsonify({
            'success': True,
            'url': url,
            'result': result
        })

    except Exception as e:
        logger.error(f"API Error: {e}")
        return jsonify({
            'success': False,
            'error': str(e)
        }), 500


@app.errorhandler(404)
def not_found(error):
    """404 error handler"""
    return render_template('404.html'), 404


@app.errorhandler(500)
def internal_error(error):
    """500 error handler"""
    logger.error(f"Internal Error: {error}")
    return render_template('500.html'), 500


if __name__ == '__main__':
    print("\n" + "=" * 70)
    print("TrustLink - Advanced Phishing Detection System")
    print("=" * 70)
    print("Server starting on http://127.0.0.1:5000")
    print("Press CTRL+C to quit")
    print("=" * 70 + "\n")

    app.run(debug=True, host='0.0.0.0', port=5000)