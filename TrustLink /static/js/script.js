

document.addEventListener('DOMContentLoaded', function() {
    initializeApp();
});

function initializeApp() {
    initFormValidation();
    initAlertSystem();
    initCopyToClipboard();
    initNumberAnimation();
    initSmoothScroll();
    initButtonEffects();
    detectMobileDevice();

    console.log('TrustLink - Protecting your clicks!');
}

// Form validation
function initFormValidation() {
    const form = document.querySelector('form[action="/scan"]');
    const urlInput = document.getElementById('url');

    if (!form || !urlInput) return;

    form.addEventListener('submit', function(e) {
        const url = urlInput.value.trim();

        if (!url) {
            e.preventDefault();
            showAlert('Please enter a URL!', 'warning');
            urlInput.focus();
            return false;
        }

        if (!isValidURL(url)) {
            e.preventDefault();
            showAlert('Please enter a valid URL! Example: https://example.com', 'warning');
            urlInput.focus();
            return false;
        }

        showLoadingState(form);
    });

    // Real-time validation
    urlInput.addEventListener('input', function() {
        this.classList.remove('is-invalid', 'is-valid');

        if (this.value.trim()) {
            if (isValidURL(this.value.trim())) {
                this.classList.add('is-valid');
            } else {
                this.classList.add('is-invalid');
            }
        }
    });
}

// URL validation
function isValidURL(string) {
    let url = string;
    if (!url.startsWith('http://') && !url.startsWith('https://')) {
        url = 'http://' + url;
    }

    try {
        const urlObj = new URL(url);
        return (urlObj.protocol === 'http:' || urlObj.protocol === 'https:') &&
               urlObj.hostname.includes('.');
    } catch (error) {
        return false;
    }
}

// Loading state
function showLoadingState(form) {
    const submitBtn = form.querySelector('button[type="submit"]');

    if (submitBtn) {
        submitBtn.dataset.originalText = submitBtn.innerHTML;
        submitBtn.innerHTML = `
            <span class="spinner-border spinner-border-sm me-2" role="status"></span>
            Scanning...
        `;
        submitBtn.disabled = true;
    }
}

// Alert system
function initAlertSystem() {
    const alerts = document.querySelectorAll('.alert');

    alerts.forEach(alert => {
        if (!alert.querySelector('.btn-close')) {
            const closeBtn = document.createElement('button');
            closeBtn.className = 'btn-close';
            closeBtn.setAttribute('data-bs-dismiss', 'alert');
            alert.appendChild(closeBtn);
        }

        setTimeout(() => {
            fadeOutAlert(alert);
        }, 5000);
    });
}

function fadeOutAlert(alert) {
    alert.style.transition = 'opacity 0.5s ease';
    alert.style.opacity = '0';

    setTimeout(() => {
        if (alert.parentNode) {
            alert.remove();
        }
    }, 500);
}

function showAlert(message, type = 'info') {
    const alertDiv = document.createElement('div');
    alertDiv.className = `alert alert-${type} alert-dismissible fade show`;
    alertDiv.role = 'alert';
    alertDiv.innerHTML = `
        ${message}
        <button type="button" class="btn-close" data-bs-dismiss="alert"></button>
    `;

    const container = document.querySelector('.container');
    if (container) {
        container.insertBefore(alertDiv, container.firstChild);
        setTimeout(() => fadeOutAlert(alertDiv), 5000);
    }
}

// Copy to clipboard
function initCopyToClipboard() {
    const codeElements = document.querySelectorAll('code');

    codeElements.forEach(code => {
        code.style.cursor = 'pointer';
        code.title = 'Click to copy';
        code.classList.add('copy-code');

        code.addEventListener('click', function() {
            copyToClipboard(this);
        });
    });
}

function copyToClipboard(element) {
    const text = element.textContent;

    navigator.clipboard.writeText(text).then(() => {
        const originalHTML = element.innerHTML;

        element.innerHTML = '<i class="fas fa-check text-success"></i> Copied!';
        element.classList.add('copied');

        setTimeout(() => {
            element.innerHTML = originalHTML;
            element.classList.remove('copied');
        }, 2000);
    }).catch(err => {
        console.error('Copy failed:', err);
        showAlert('Failed to copy URL', 'danger');
    });
}

// Number animation
function initNumberAnimation() {
    const numbers = document.querySelectorAll('.card h2');

    numbers.forEach(element => {
        const text = element.textContent.trim();
        const number = parseInt(text);

        if (!isNaN(number) && number > 0) {
            animateNumber(element, number);
        }
    });
}

function animateNumber(element, target) {
    let current = 0;
    const increment = target / 30;
    const duration = 1500;
    const stepTime = duration / 30;

    const timer = setInterval(() => {
        current += increment;

        if (current >= target) {
            element.textContent = target;
            clearInterval(timer);
        } else {
            element.textContent = Math.floor(current);
        }
    }, stepTime);
}

// Button effects
function initButtonEffects() {
    const buttons = document.querySelectorAll('.btn');

    buttons.forEach(button => {
        button.addEventListener('mouseenter', function() {
            if (!this.disabled) {
                this.style.transform = 'translateY(-2px)';
                this.style.boxShadow = '0 5px 15px rgba(0, 0, 0, 0.2)';
            }
        });

        button.addEventListener('mouseleave', function() {
            this.style.transform = 'translateY(0)';
            this.style.boxShadow = '';
        });

        button.addEventListener('click', function() {
            if (this.dataset.clicked === 'true') {
                return false;
            }
        });
    });
}

// Smooth scroll
function initSmoothScroll() {
    const links = document.querySelectorAll('a[href^="#"]');

    links.forEach(anchor => {
        anchor.addEventListener('click', function(e) {
            const href = this.getAttribute('href');

            if (href === '#') return;

            e.preventDefault();
            const target = document.querySelector(href);

            if (target) {
                target.scrollIntoView({
                    behavior: 'smooth',
                    block: 'start'
                });
            }
        });
    });
}

// Mobile device detection
function detectMobileDevice() {
    const isMobile = /Android|webOS|iPhone|iPad|iPod|BlackBerry|IEMobile|Opera Mini/i.test(navigator.userAgent);

    if (isMobile) {
        document.body.classList.add('mobile-device');

        const viewport = document.querySelector('meta[name="viewport"]');
        if (viewport) {
            viewport.setAttribute('content',
                'width=device-width, initial-scale=1.0, maximum-scale=1.0, user-scalable=no'
            );
        }
    }
}

// Error handler
window.addEventListener('error', function(e) {
    console.error('Application error:', e.message);
});

// Performance utilities
function debounce(func, wait) {
    let timeout;
    return function executedFunction(...args) {
        const later = () => {
            clearTimeout(timeout);
            func(...args);
        };
        clearTimeout(timeout);
        timeout = setTimeout(later, wait);
    };
}

function throttle(func, limit) {
    let inThrottle;
    return function(...args) {
        if (!inThrottle) {
            func.apply(this, args);
            inThrottle = true;
            setTimeout(() => inThrottle = false, limit);
        }
    };
}

// Utility functions
function formatDate(dateString) {
    const date = new Date(dateString);
    return date.toLocaleDateString('en-US', {
        year: 'numeric',
        month: 'long',
        day: 'numeric',
        hour: '2-digit',
        minute: '2-digit'
    });
}

function shortenURL(url, maxLength = 50) {
    if (url.length <= maxLength) return url;
    return url.substring(0, maxLength) + '...';
}

// Export for external use
window.TrustLink = {
    isValidURL,
    copyToClipboard,
    showAlert,
    formatDate,
    shortenURL
};