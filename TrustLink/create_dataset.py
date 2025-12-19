"""
Create Simple Dataset for Training
Generates a basic phishing detection dataset with safe and phishing URLs
"""

import pandas as pd
import os

# Create datasets directory if it doesn't exist
if not os.path.exists('datasets'):
    os.makedirs('datasets')

# Safe URLs (label = 0)
safe_urls = [
    'https://www.google.com',
    'https://www.facebook.com',
    'https://www.youtube.com',
    'https://www.twitter.com',
    'https://www.instagram.com',
    'https://www.linkedin.com',
    'https://www.github.com',
    'https://www.stackoverflow.com',
    'https://www.wikipedia.org',
    'https://www.amazon.com',
    'https://www.apple.com',
    'https://www.microsoft.com',
    'https://www.netflix.com',
    'https://www.reddit.com',
    'https://www.bbc.com',
    'https://www.cnn.com',
    'https://www.nytimes.com',
    'https://www.medium.com',
    'https://www.adobe.com',
    'https://www.dropbox.com',
    'https://www.spotify.com',
    'https://www.zoom.us',
    'https://www.slack.com',
    'https://www.trello.com',
    'https://www.notion.so',
    'https://www.canva.com',
    'https://www.figma.com',
    'https://www.paypal.com',
    'https://www.ebay.com',
    'https://www.walmart.com',
    'https://www.bestbuy.com',
    'https://www.target.com',
    'https://www.ikea.com',
    'https://www.nike.com',
    'https://www.adidas.com',
    'https://www.zara.com',
    'https://www.hm.com',
    'https://www.booking.com',
    'https://www.airbnb.com',
    'https://www.tripadvisor.com',
]

# Phishing URLs (label = 1)
phishing_urls = [
    'http://secure-login-verify-account-paypal.com',
    'http://update-your-bank-account-now.com',
    'http://192.168.1.1/admin/login.php',
    'http://confirm-your-apple-id-security.com',
    'http://verify-amazon-account-suspended.net',
    'http://facebook-security-check-required.org',
    'http://google-account-recovery-urgent.info',
    'http://netflix-payment-failed-update.biz',
    'http://microsoft-office-license-expired.xyz',
    'http://bank-of-america-secure-login-verify.com',
    'http://chase-bank-account-verification-needed.net',
    'http://wells-fargo-security-alert-action-required.org',
    'http://paypal-limited-account-restore-access.info',
    'http://ebay-suspicious-activity-confirm-identity.biz',
    'http://instagram-copyright-violation-verify.xyz',
    'http://linkedin-unusual-activity-detected.com',
    'http://twitter-account-suspended-appeal.net',
    'http://apple-icloud-storage-full-upgrade.org',
    'http://spotify-premium-free-trial-claim.info',
    'http://amazon-prime-membership-expired.biz',
    'http://whatsapp-security-code-verify.xyz',
    'http://telegram-account-banned-appeal.com',
    'http://discord-nitro-free-claim-now.net',
    'http://steam-account-vac-ban-appeal.org',
    'http://playstation-network-password-reset.info',
    'http://xbox-live-account-suspended.biz',
    'http://blizzard-battle-net-security-alert.xyz',
    'http://epic-games-account-verify-email.com',
    'http://roblox-free-robux-generator.net',
    'http://tiktok-verification-badge-apply.org',
    'http://snapchat-account-locked-unlock.info',
    'http://zoom-meeting-recording-download.biz',
    'http://dropbox-shared-file-view-now.xyz',
    'http://google-drive-document-access.com',
    'http://onedrive-file-sharing-expired.net',
    'http://icloud-backup-restore-download.org',
    'http://gmail-account-storage-full.info',
    'http://outlook-mailbox-quota-exceeded.biz',
    'http://yahoo-mail-security-check.xyz',
    'http://aol-account-password-reset.com',
]

# Create DataFrame
data = []
for url in safe_urls:
    data.append({'url': url, 'label': 0})

for url in phishing_urls:
    data.append({'url': url, 'label': 1})

df = pd.DataFrame(data)

# Shuffle data
df = df.sample(frac=1, random_state=42).reset_index(drop=True)

# Save to CSV
df.to_csv('datasets/phishing_website_dataset.csv', index=False)

print("Dataset created successfully!")
print(f"Safe URLs: {len(safe_urls)}")
print(f"Phishing URLs: {len(phishing_urls)}")
print(f"Total: {len(df)}")
print(f"File: datasets/phishing_website_dataset.csv")
print(f"\nSample data:")
print(df.head(10))