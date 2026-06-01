/**
 * Real-time Log Streaming with SSE
 */

let eventSource = null;
let isStreaming = false;
let isPaused = false;
let logBuffer = [];
let anomalyCount = 0;

const STREAMING_EVENT_TYPES = {
  PROGRESS: 'progress',
  ANOMALY: 'anomaly',
  COMPLETE: 'complete',
  ERROR: 'error'
};

function initStreaming() {
  const startBtn = document.getElementById('startStreamingBtn');
  const stopBtn = document.getElementById('stopStreamingBtn');
  const pauseBtn = document.getElementById('pauseStreamingBtn');
  const clearBtn = document.getElementById('clearStreamingBtn');
  
  if (startBtn) startBtn.addEventListener('click', startStreaming);
  if (stopBtn) stopBtn.addEventListener('click', stopStreaming);
  if (pauseBtn) pauseBtn.addEventListener('click', togglePause);
  if (clearBtn) clearBtn.addEventListener('click', clearStreamingLog);
  
  initAnomalyFilters();
}

async function startStreaming() {
  if (isStreaming) {
    showToast('Streaming already active');
    return;
  }
  
  const fileInput = document.getElementById('logFile');
  const file = fileInput?.files[0];
  
  if (!file) {
    showToast('Please select a log file first');
    return;
  }
  
  isStreaming = true;
  isPaused = false;
  anomalyCount = 0;
  logBuffer = [];
  resetStats();
  clearStreamingLog();
  
  updateStreamingUI();
  
  const formData = new FormData();
  formData.append('file', file);
  
  try {
    const token = localStorage.getItem('access_token');
    const response = await fetch('http://localhost:8000/stream-analyze', {
      method: 'POST',
      headers: token ? { 'Authorization': `Bearer ${token}` } : {},
      body: formData
    });
    
    const reader = response.body.getReader();
    const decoder = new TextDecoder();
    
    while (isStreaming) {
      const { done, value } = await reader.read();
      if (done) break;
      
      const chunk = decoder.decode(value);
      const lines = chunk.split('\n');
      
      for (const line of lines) {
        if (line.startsWith('data: ')) {
          const data = JSON.parse(line.slice(6));
          processStreamEvent(data);
        }
      }
    }
  } catch (error) {
    console.error('Streaming error:', error);
    showToast('Streaming error: ' + error.message);
    stopStreaming();
  }
}

function processStreamEvent(event) {
  if (isPaused) {
    logBuffer.push(event);
    return;
  }
  
  switch(event.type) {
    case STREAMING_EVENT_TYPES.PROGRESS:
      updateProgress(event.percent, event.message);
      break;
      
    case STREAMING_EVENT_TYPES.ANOMALY:
      addAnomalyToLog(event);
      anomalyCount++;
      updateAnomalyCount();
      break;
      
    case STREAMING_EVENT_TYPES.COMPLETE:
      addSystemMessage('Analysis completed successfully', 'success');
      stopStreaming();
      break;
      
    case STREAMING_EVENT_TYPES.ERROR:
      addSystemMessage('Error: ' + event.message, 'error');
      stopStreaming();
      break;
  }
}

function addAnomalyToLog(anomaly) {
  const container = document.getElementById('streamingLogContainer');
  if (!container) return;
  
  const logLine = document.createElement('div');
  logLine.className = 'streaming-log-line';
  
  const anomalyType = detectAnomalyType(anomaly.details || anomaly.reason || '');
  const anomalyClass = getAnomalyClass(anomalyType);
  if (anomalyClass) {
    logLine.classList.add(anomalyClass);
    updateStats(anomalyType);
  }
  
  const timestamp = new Date().toLocaleTimeString();
  const severityBadge = anomaly.severity === 'CRITICAL' 
    ? '<span style="color:#ef4444; font-weight:bold;">[CRITICAL]</span> '
    : '<span style="color:#f59e0b;">[WARNING]</span> ';
  
  logLine.innerHTML = `
    <span style="color:#64748b;">[${timestamp}]</span>
    ${severityBadge}
    <span style="color:#e2e8f0;">${anomaly.start} → ${anomaly.end}</span>
    <span style="color:#f59e0b;"> (${anomaly.duration}s gap)</span>
    <div style="font-size:10px; color:#94a3b8; margin-top:4px;">
      📍 ${anomaly.details || 'Temporal anomaly detected'}
    </div>
  `;
  
  container.appendChild(logLine);
  if (!isPaused) {
    logLine.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
  }
  
  applyFilters();
}

function addSystemMessage(message, type = 'info') {
  const container = document.getElementById('streamingLogContainer');
  if (!container) return;
  
  const logLine = document.createElement('div');
  logLine.className = 'streaming-log-line';
  logLine.style.background = type === 'error' ? 'rgba(239,68,68,0.1)' : 'rgba(59,130,246,0.1)';
  
  const timestamp = new Date().toLocaleTimeString();
  const icon = type === 'error' ? '❌' : type === 'success' ? '✅' : 'ℹ️';
  
  logLine.innerHTML = `
    <span style="color:#64748b;">[${timestamp}]</span>
    <span>${icon} ${message}</span>
  `;
  
  container.appendChild(logLine);
  logLine.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
}

function updateProgress(percent, message) {
  const progressFill = document.getElementById('streamProgressFill');
  const progressPercent = document.getElementById('streamProgressPercent');
  const progressMessage = document.getElementById('streamProgressMessage');
  
  if (progressFill) progressFill.style.width = `${percent}%`;
  if (progressPercent) progressPercent.textContent = `${percent}%`;
  if (progressMessage) progressMessage.textContent = message;
}

function updateAnomalyCount() {
  const countEl = document.getElementById('anomalyCount');
  if (countEl) {
    countEl.textContent = anomalyCount;
  }
}

function togglePause() {
  isPaused = !isPaused;
  const pauseBtn = document.getElementById('pauseStreamingBtn');
  
  if (isPaused) {
    if (pauseBtn) pauseBtn.textContent = 'Resume';
    addSystemMessage('Streaming paused - new anomalies buffered', 'info');
  } else {
    if (pauseBtn) pauseBtn.textContent = 'Pause';
    addSystemMessage('Streaming resumed', 'info');
    flushBuffer();
  }
}

function flushBuffer() {
  while (logBuffer.length > 0) {
    const event = logBuffer.shift();
    processStreamEvent(event);
  }
}

function clearStreamingLog() {
  const container = document.getElementById('streamingLogContainer');
  if (container) {
    container.innerHTML = '';
  }
  anomalyCount = 0;
  updateAnomalyCount();
  resetStats();
  updateProgress(0, 'Ready');
}

function stopStreaming() {
  isStreaming = false;
  isPaused = false;
  updateStreamingUI();
  addSystemMessage('Streaming stopped', 'info');
}

function updateStreamingUI() {
  const startBtn = document.getElementById('startStreamingBtn');
  const stopBtn = document.getElementById('stopStreamingBtn');
  const pauseBtn = document.getElementById('pauseStreamingBtn');
  
  if (startBtn) startBtn.disabled = isStreaming;
  if (stopBtn) stopBtn.disabled = !isStreaming;
  if (pauseBtn) pauseBtn.disabled = !isStreaming;
}

// Initialize on DOM load
document.addEventListener('DOMContentLoaded', () => {
  initStreaming();
});