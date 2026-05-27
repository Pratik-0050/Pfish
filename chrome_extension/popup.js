/**
 * Popup script for Phishing URL Detector
 * Displays prediction results and handles user interactions
 */

let currentUrl = '';
let currentPrediction = null;

// DOM elements
const currentUrlEl = document.getElementById('current-url');
const riskBadgeEl = document.getElementById('risk-badge');
const confidenceFillEl = document.getElementById('confidence-fill');
const confidenceTextEl = document.getElementById('confidence-text');
const featuresListEl = document.getElementById('features-list');
const reportBtn = document.getElementById('report-btn');
const refreshBtn = document.getElementById('refresh-btn');
const statusMessageEl = document.getElementById('status-message');

/**
 * Initialize popup when loaded
 */
document.addEventListener('DOMContentLoaded', () => {
  loadCurrentTab();
  setupEventListeners();
});

/**
 * Load the current active tab's URL and prediction
 */
function loadCurrentTab() {
  chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
    if (tabs.length > 0) {
      const tab = tabs[0];
      currentUrl = tab.url;
      currentUrlEl.textContent = truncateUrl(currentUrl, 50);
      
      // Get prediction from background script
      chrome.runtime.sendMessage(
        { action: 'getPrediction' },
        (response) => {
          if (response) {
            currentPrediction = response;
            displayPrediction(response);
          } else {
            // Try to get from storage
            chrome.storage.local.get(['lastPrediction'], (result) => {
              if (result.lastPrediction) {
                displayPrediction(result.lastPrediction);
              } else {
                showNoData();
              }
            });
          }
        }
      );
    }
  });
}

/**
 * Set up event listeners for buttons
 */
function setupEventListeners() {
  reportBtn.addEventListener('click', handleReport);
  refreshBtn.addEventListener('click', handleRefresh);
}

/**
 * Display prediction results in the popup
 */
function displayPrediction(prediction) {
  // Update risk level badge
  riskBadgeEl.textContent = prediction.risk_level;
  riskBadgeEl.className = 'badge ' + prediction.risk_level.toLowerCase();
  
  // Update confidence progress bar and text
  const confidence = prediction.confidence;
  confidenceFillEl.style.width = confidence + '%';
  confidenceTextEl.textContent = confidence.toFixed(1) + '%';
  
  // Update confidence text color based on risk
  if (prediction.risk_level === 'HIGH') {
    confidenceTextEl.style.color = '#ff4444';
  } else if (prediction.risk_level === 'MEDIUM') {
    confidenceTextEl.style.color = '#ffa500';
  } else {
    confidenceTextEl.style.color = '#00cc00';
  }
  
  // Update triggered features list
  featuresListEl.innerHTML = '';
  if (prediction.triggered_features && prediction.triggered_features.length > 0) {
    prediction.triggered_features.forEach(feature => {
      const li = document.createElement('li');
      li.textContent = formatFeatureName(feature);
      featuresListEl.appendChild(li);
    });
  } else {
    const li = document.createElement('li');
    li.textContent = 'No suspicious features detected';
    li.style.color = '#00cc00';
    featuresListEl.appendChild(li);
  }
  
  // Update report button state
  reportBtn.disabled = !prediction.is_phishing;
  reportBtn.textContent = prediction.is_phishing ? 'Report as Safe' : 'URL is Safe';
}

/**
 * Handle "Report as Safe" button click
 */
function handleReport() {
  if (!currentPrediction || !currentPrediction.is_phishing) {
    return;
  }
  
  reportBtn.disabled = true;
  reportBtn.textContent = 'Reporting...';
  
  chrome.runtime.sendMessage(
    { action: 'reportSafe', url: currentUrl },
    (response) => {
      if (response && response.success) {
        showStatus('URL reported as safe!', 'success');
        reportBtn.textContent = 'Reported ✓';
        // Refresh display
        setTimeout(() => {
          loadCurrentTab();
        }, 1000);
      } else {
        showStatus('Failed to report URL', 'error');
        reportBtn.disabled = false;
        reportBtn.textContent = 'Report as Safe';
      }
    }
  );
}

/**
 * Handle refresh button click
 */
function handleRefresh() {
  showStatus('Refreshing...', 'info');
  loadCurrentTab();
  setTimeout(() => {
    showStatus('', '');
  }, 1000);
}

/**
 * Show status message
 */
function showStatus(message, type) {
  statusMessageEl.textContent = message;
  statusMessageEl.className = 'status-message';
  if (type === 'error') {
    statusMessageEl.classList.add('error');
  }
}

/**
 * Show "no data" state
 */
function showNoData() {
  riskBadgeEl.textContent = '--';
  riskBadgeEl.className = 'badge';
  confidenceFillEl.style.width = '0%';
  confidenceTextEl.textContent = '--%';
  featuresListEl.innerHTML = '<li>No prediction data available</li>';
  reportBtn.disabled = true;
}

/**
 * Format feature name for display
 */
function formatFeatureName(feature) {
  return feature
    .split('_')
    .map(word => word.charAt(0).toUpperCase() + word.slice(1))
    .join(' ');
}

/**
 * Truncate URL for display
 */
function truncateUrl(url, maxLength) {
  if (url.length <= maxLength) return url;
  return url.substring(0, maxLength - 3) + '...';
}
