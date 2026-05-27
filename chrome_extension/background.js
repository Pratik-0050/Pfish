/**
 * Background service worker for Phishing URL Detector
 * Listens to tab updates and checks URLs against the Flask API
 */

const API_BASE_URL = 'http://localhost:5000';
let lastCheckedUrl = '';
let currentPrediction = null;

// Store for reported URLs (false positives)
const REPORTED_URLS_KEY = 'reportedUrls';

/**
 * Initialize extension on install
 */
chrome.runtime.onInstalled.addListener(() => {
  console.log('Phishing URL Detector installed');
  chrome.storage.local.set({ [REPORTED_URLS_KEY]: [] });
});

/**
 * Listen for tab updates (URL changes, page loads)
 */
chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
  // Only check when the page has finished loading
  if (changeInfo.status === 'complete' && tab.url) {
    checkUrl(tab.url, tabId);
  }
});

/**
 * Listen for tab activation (switching between tabs)
 */
chrome.tabs.onActivated.addListener((activeInfo) => {
  chrome.tabs.get(activeInfo.tabId, (tab) => {
    if (tab.url) {
      checkUrl(tab.url, tab.id);
    }
  });
});

/**
 * Check a URL against the phishing detection API
 */
async function checkUrl(url, tabId) {
  // Skip non-HTTP URLs and already checked URLs
  if (!url.startsWith('http') || url === lastCheckedUrl) {
    return;
  }
  
  // Skip if URL was reported as safe
  const reported = await getReportedUrls();
  if (reported.includes(url)) {
    console.log('URL was reported as safe, skipping:', url);
    updateBadge('safe', tabId);
    return;
  }
  
  lastCheckedUrl = url;
  
  try {
    console.log('Checking URL:', url);
    
    const response = await fetch(`${API_BASE_URL}/predict`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ url: url })
    });
    
    if (!response.ok) {
      throw new Error(`API error: ${response.status}`);
    }
    
    const result = await response.json();
    currentPrediction = result;
    
    // Update badge based on risk level
    updateBadge(result.risk_level, tabId);
    
    // Store result for popup
    chrome.storage.local.set({ lastPrediction: result });
    
    // If HIGH risk, optionally block/redirect
    if (result.risk_level === 'HIGH' && result.is_phishing) {
      console.warn('HIGH risk URL detected:', url);
      // Could implement redirect to warning page here
    }
    
  } catch (error) {
    console.error('Error checking URL:', error);
    updateBadge('error', tabId);
  }
}

/**
 * Update the extension badge based on risk level
 */
function updateBadge(riskLevel, tabId) {
  let badgeText = '';
  let badgeColor = '';
  
  switch (riskLevel.toLowerCase()) {
    case 'high':
      badgeText = '🔴';
      badgeColor = '#FF0000'; // Red
      break;
    case 'medium':
      badgeText = '🟡';
      badgeColor = '#FFA500'; // Orange
      break;
    case 'low':
    case 'safe':
      badgeText = '🟢';
      badgeColor = '#00FF00'; // Green
      break;
    case 'error':
      badgeText = '⚠️';
      badgeColor = '#808080'; // Gray
      break;
    default:
      badgeText = '?';
      badgeColor = '#808080';
  }
  
  chrome.action.setBadgeText({
    text: badgeText,
    tabId: tabId
  });
  
  chrome.action.setBadgeBackgroundColor({
    color: badgeColor,
    tabId: tabId
  });
}

/**
 * Get list of reported URLs (false positives)
 */
async function getReportedUrls() {
  return new Promise((resolve) => {
    chrome.storage.local.get([REPORTED_URLS_KEY], (result) => {
      resolve(result[REPORTED_URLS_KEY] || []);
    });
  });
}

/**
 * Report a URL as safe (false positive)
 */
async function reportUrlAsSafe(url) {
  const reported = await getReportedUrls();
  if (!reported.includes(url)) {
    reported.push(url);
    await chrome.storage.local.set({ [REPORTED_URLS_KEY]: reported });
    console.log('URL reported as safe:', url);
    return true;
  }
  return false;
}

/**
 * Listen for messages from popup
 */
chrome.runtime.onMessage.addListener((request, sender, sendResponse) => {
  if (request.action === 'getPrediction') {
    sendResponse(currentPrediction);
  } else if (request.action === 'reportSafe') {
    reportUrlAsSafe(request.url).then((success) => {
      sendResponse({ success });
    });
    return true; // Keep message channel open for async response
  }
});
