"""
NLP Content Analyzer
Analyzes webpage content for suspicious phishing indicators
"""

import requests
from bs4 import BeautifulSoup
from langdetect import detect, DetectorFactory, LangDetectException
import re
import warnings

warnings.filterwarnings('ignore')

# Ensure consistent results
DetectorFactory.seed = 0


class ContentAnalyzer:
    def __init__(self):
        """Initialize the content analyzer"""
        self.suspicious_keywords = {
            'en': [
                'verify', 'account', 'suspended', 'locked', 'urgent', 'immediate',
                'confirm', 'update', 'secure', 'click here', 'act now', 'limited time',
                'winner', 'congratulations', 'claim', 'free', 'bonus', 'gift card',
                'password', 'credit card', 'bank', 'paypal', 'login', 'sign in',
                'validate', 'restore', 'unusual activity', 'security alert', 'verify account',
                'reset password', 'billing information', 'payment failed', 'expired',
                'action required', 'authorize', 'authentication', 'suspended account'
            ],
            'ar': [
                'تحقق', 'حساب', 'معلق', 'مقفل', 'عاجل', 'فوري',
                'تأكيد', 'تحديث', 'آمن', 'اضغط هنا', 'الآن', 'وقت محدود',
                'فائز', 'مبروك', 'استلام', 'مجاني', 'هدية', 'بطاقة',
                'كلمة المرور', 'بطاقة ائتمان', 'بنك', 'تسجيل الدخول',
                'تحديث الحساب', 'معلومات الدفع', 'فشل الدفع', 'منتهي الصلاحية'
            ]
        }

        self.headers = {
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
            'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,*/*;q=0.8',
            'Accept-Language': 'en-US,en;q=0.9,ar;q=0.8',
            'Accept-Encoding': 'gzip, deflate',
            'Connection': 'keep-alive',
        }

    def fetch_page_content(self, url, timeout=10):
        """
        Fetch page content with improved error handling

        Args:
            url: URL to fetch
            timeout: Request timeout in seconds

        Returns:
            str: HTML content or None if failed
        """
        try:
            # Add protocol if missing
            if not url.startswith(('http://', 'https://')):
                url = 'http://' + url

            response = requests.get(
                url,
                headers=self.headers,
                timeout=timeout,
                verify=False,  # Ignore SSL errors
                allow_redirects=True
            )

            response.raise_for_status()
            return response.text

        except requests.exceptions.Timeout:
            print(f"Timeout: {url}")
            return None
        except requests.exceptions.SSLError:
            print(f"SSL Error: {url}")
            # Try again without SSL verification
            try:
                response = requests.get(url, headers=self.headers, timeout=timeout, verify=False)
                return response.text
            except:
                return None
        except requests.exceptions.ConnectionError:
            print(f"Connection Error: {url}")
            return None
        except requests.exceptions.RequestException as e:
            print(f"Request Error: {e}")
            return None
        except Exception as e:
            print(f"Error fetching content: {e}")
            return None

    def extract_text(self, html_content):
        """
        Extract text from HTML with improved cleaning

        Args:
            html_content: HTML string

        Returns:
            str: Cleaned text content
        """
        try:
            soup = BeautifulSoup(html_content, 'lxml')

            # Remove scripts, styles, and comments
            for element in soup(["script", "style", "meta", "link", "noscript"]):
                element.decompose()

            # Remove HTML comments
            for comment in soup.findAll(text=lambda text: isinstance(text, str) and text.strip().startswith('<!--')):
                comment.extract()

            # Extract text
            text = soup.get_text(separator=' ', strip=True)

            # Clean text
            text = re.sub(r'\s+', ' ', text)  # Remove extra whitespace
            text = re.sub(r'[\r\n\t]+', ' ', text)  # Remove line breaks
            text = text.strip()

            return text

        except Exception as e:
            print(f"Error extracting text: {e}")
            return ""

    def detect_language(self, text):
        """
        Detect text language with error handling

        Args:
            text: Text to analyze

        Returns:
            str: Language code or 'unknown'
        """
        try:
            if not text or len(text.strip()) < 20:
                return 'unknown'

            # Use first 2000 characters for detection
            sample_text = text[:2000].strip()

            if len(sample_text) < 20:
                return 'unknown'

            lang = detect(sample_text)
            return lang

        except LangDetectException:
            print("Language detection failed")
            return 'unknown'
        except Exception as e:
            print(f"Error detecting language: {e}")
            return 'unknown'

    def get_language_name(self, lang_code):
        """
        Get language name from code

        Args:
            lang_code: Language code

        Returns:
            str: Language name
        """
        languages = {
            'ar': 'Arabic',
            'en': 'English',
            'fr': 'French',
            'es': 'Spanish',
            'de': 'German',
            'it': 'Italian',
            'tr': 'Turkish',
            'ru': 'Russian',
            'zh-cn': 'Chinese',
            'zh-tw': 'Chinese',
            'ja': 'Japanese',
            'ko': 'Korean',
            'pt': 'Portuguese',
            'nl': 'Dutch',
            'pl': 'Polish',
            'unknown': 'Unknown'
        }
        return languages.get(lang_code, lang_code.upper())

    def find_suspicious_keywords(self, text, language='en'):
        """
        Search for suspicious keywords with count

        Args:
            text: Text to analyze
            language: Language code

        Returns:
            list: Found keywords with counts
        """
        if not text:
            return []

        text_lower = text.lower()

        # Select keywords by language
        keywords = self.suspicious_keywords.get(language, self.suspicious_keywords['en'])

        found_keywords = []

        for keyword in keywords:
            keyword_lower = keyword.lower()
            count = text_lower.count(keyword_lower)

            if count > 0:
                found_keywords.append({
                    'keyword': keyword,
                    'count': count
                })

        # Sort by count
        found_keywords.sort(key=lambda x: x['count'], reverse=True)

        return found_keywords

    def calculate_suspicion_score(self, found_keywords, text_length):
        """
        Calculate suspicion score based on:
        1. Number of suspicious keywords
        2. Repetition of each keyword
        3. Ratio of suspicious words to total text

        Args:
            found_keywords: List of found keywords
            text_length: Length of text

        Returns:
            int: Suspicion score (0-100)
        """
        if not found_keywords or text_length == 0:
            return 0

        # Base score
        base_score = len(found_keywords) * 5  # 5 points per suspicious keyword

        # Repetition score
        repetition_score = 0
        total_suspicious_words = 0

        for item in found_keywords:
            count = item['count']
            total_suspicious_words += count

            if count > 1:
                repetition_score += (count - 1) * 3  # 3 points per additional occurrence

        # Calculate ratio of suspicious words
        word_count = len(text_length.split()) if isinstance(text_length, str) else text_length / 5
        if word_count > 0:
            density_score = (total_suspicious_words / word_count) * 100
        else:
            density_score = 0

        # Final score
        total_score = base_score + repetition_score + (density_score * 0.5)

        # Cap at 100
        return min(int(total_score), 100)

    def analyze_url(self, url):
        """
        Comprehensive URL analysis

        Args:
            url: URL to analyze

        Returns:
            dict: Analysis results
        """
        result = {
            'success': False,
            'language': 'unknown',
            'language_name': 'Unknown',
            'text_length': 0,
            'suspicious_keywords': [],
            'suspicion_score': 0,
            'error': None
        }

        try:
            # 1. Fetch content
            print(f"Fetching content from: {url[:50]}...")
            html_content = self.fetch_page_content(url)

            if not html_content:
                result['error'] = 'Failed to fetch page content'
                return result

            # 2. Extract text
            print(f"Extracting text...")
            text = self.extract_text(html_content)
            result['text_length'] = len(text)

            if len(text) < 20:
                result['error'] = 'Page content too short'
                result['success'] = True  # Consider successful but insufficient content
                return result

            # 3. Detect language
            print(f"Detecting language...")
            language = self.detect_language(text)
            result['language'] = language
            result['language_name'] = self.get_language_name(language)

            # 4. Find suspicious keywords
            print(f"Searching for suspicious keywords...")
            suspicious = self.find_suspicious_keywords(text, language)
            result['suspicious_keywords'] = suspicious[:10]  # Top 10 keywords

            # 5. Calculate suspicion score
            result['suspicion_score'] = self.calculate_suspicion_score(suspicious, len(text))

            result['success'] = True
            print(f"Analysis complete")

        except Exception as e:
            result['error'] = f'Analysis error: {str(e)}'
            print(f"Error: {result['error']}")

        return result


# Testing
if __name__ == '__main__':
    analyzer = ContentAnalyzer()

    test_urls = [
        'https://www.google.com',
        'https://www.facebook.com',
        'http://secure-paypal-verify.com'  # Example phishing URL
    ]

    print("=" * 70)
    print("Testing NLP Content Analyzer")
    print("=" * 70)

    for i, url in enumerate(test_urls, 1):
        print(f"\n{i}. URL: {url}")
        print("-" * 70)

        result = analyzer.analyze_url(url)

        if result['success']:
            print(f"Analysis successful")
            print(f"Language: {result['language_name']} ({result['language']})")
            print(f"Text length: {result['text_length']:,} characters")
            print(f"Suspicion score: {result['suspicion_score']}/100")

            if result['suspicion_score'] > 50:
                print(f"WARNING: Suspicious content!")
            elif result['suspicion_score'] > 30:
                print(f"CAUTION: Potentially suspicious content")
            else:
                print(f"Content appears safe")

            if result['suspicious_keywords']:
                print(f"\nSuspicious keywords ({len(result['suspicious_keywords'])}):")
                for item in result['suspicious_keywords'][:5]:
                    print(f"   - '{item['keyword']}' (found {item['count']} times)")
        else:
            print(f"Analysis failed: {result['error']}")

    print("\n" + "=" * 70)
    print("Testing Complete")
    print("=" * 70)