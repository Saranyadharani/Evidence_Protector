/**
 * Anomaly Filters - Real-time filtering for streaming anomalies
 */

let activeFilters = {
  timeVoid: true,
  logShaving: true,
  hashMismatch: true,
  critical: true
};

let filterStats = {
  timeVoid: 0,
  logShaving: 0,
  hashMismatch: 0,
  critical: 0
};

function initAnomalyFilters() {
  const filters = document.querySelectorAll('.filter-chip');
  filters.forEach(chip => {
    chip.addEventListener('click', () => {
      const filterType = chip.dataset.filter;
      if (filterType === 'all') {
        resetAllFilters();
      } else {
        toggleFilter(filterType);
      }
      applyFilters();
    });
  });
}

function toggleFilter(filterType) {
  if (activeFilters.hasOwnProperty(filterType)) {
    activeFilters[filterType] = !activeFilters[filterType];
    updateFilterUI(filterType);
  }
}

function resetAllFilters() {
  activeFilters = {
    timeVoid: true,
    logShaving: true,
    hashMismatch: true,
    critical: true
  };
  
  document.querySelectorAll('.filter-chip').forEach(chip => {
    if (chip.dataset.filter !== 'all') {
      chip.classList.add('active');
    }
  });
  
  const allChip = document.querySelector('.filter-chip[data-filter="all"]');
  if (allChip) allChip.classList.add('active');
}

function updateFilterUI(filterType) {
  const chip = document.querySelector(`.filter-chip[data-filter="${filterType}"]`);
  if (chip) {
    if (activeFilters[filterType]) {
      chip.classList.add('active');
    } else {
      chip.classList.remove('active');
    }
  }
  
  const allChip = document.querySelector('.filter-chip[data-filter="all"]');
  const allActive = Object.values(activeFilters).every(v => v === true);
  if (allChip) {
    if (allActive) {
      allChip.classList.add('active');
    } else {
      allChip.classList.remove('active');
    }
  }
}

function applyFilters() {
  const logLines = document.querySelectorAll('.streaming-log-line');
  let visibleCount = 0;
  
  logLines.forEach(line => {
    let shouldShow = true;
    
    if (!activeFilters.timeVoid && line.classList.contains('anomaly-time-void')) {
      shouldShow = false;
    }
    if (!activeFilters.logShaving && line.classList.contains('anomaly-log-shaving')) {
      shouldShow = false;
    }
    if (!activeFilters.hashMismatch && line.classList.contains('anomaly-hash-mismatch')) {
      shouldShow = false;
    }
    if (!activeFilters.critical && line.classList.contains('anomaly-critical')) {
      shouldShow = false;
    }
    
    if (shouldShow) {
      line.style.display = 'block';
      visibleCount++;
    } else {
      line.style.display = 'none';
    }
  });
  
  updateVisibleCount(visibleCount);
}

function updateVisibleCount(count) {
  const countEl = document.getElementById('visibleLinesCount');
  if (countEl) {
    countEl.textContent = count;
  }
}

function updateStats(anomalyType) {
  if (filterStats.hasOwnProperty(anomalyType)) {
    filterStats[anomalyType]++;
    const statEl = document.getElementById(`stat-${anomalyType}`);
    if (statEl) {
      statEl.textContent = filterStats[anomalyType];
    }
  }
}

function resetStats() {
  filterStats = {
    timeVoid: 0,
    logShaving: 0,
    hashMismatch: 0,
    critical: 0
  };
  
  ['timeVoid', 'logShaving', 'hashMismatch', 'critical'].forEach(type => {
    const statEl = document.getElementById(`stat-${type}`);
    if (statEl) {
      statEl.textContent = '0';
    }
  });
}

function detectAnomalyType(line) {
  const lowerLine = line.toLowerCase();
  
  if (lowerLine.includes('time void') || lowerLine.includes('temporal gap') || lowerLine.includes('blackout')) {
    return 'timeVoid';
  }
  if (lowerLine.includes('log shaving') || lowerLine.includes('truncated') || lowerLine.includes('cut')) {
    return 'logShaving';
  }
  if (lowerLine.includes('hash') || lowerLine.includes('checksum') || lowerLine.includes('integrity')) {
    return 'hashMismatch';
  }
  if (lowerLine.includes('critical') || lowerLine.includes('severe') || lowerLine.includes('tampering')) {
    return 'critical';
  }
  return null;
}

function getAnomalyClass(anomalyType) {
  switch(anomalyType) {
    case 'timeVoid': return 'anomaly-time-void';
    case 'logShaving': return 'anomaly-log-shaving';
    case 'hashMismatch': return 'anomaly-hash-mismatch';
    case 'critical': return 'anomaly-critical';
    default: return '';
  }
}