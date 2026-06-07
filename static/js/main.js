document.addEventListener('DOMContentLoaded', () => {
    // --- UI Element Selectors ---
    const form = document.getElementById('analyze-form');
    const urlInput = document.getElementById('url-input');
    const scanBtn = document.getElementById('scan-btn');
    const terminalPanel = document.getElementById('terminal-panel');
    const terminalLogs = document.getElementById('terminal-logs');
    const resultPanel = document.getElementById('result-panel');
    
    // Result details
    const riskPercentage = document.getElementById('risk-percentage');
    const gaugeFill = document.getElementById('gauge-fill-circle');
    const statusVerdict = document.getElementById('status-verdict');
    const confidenceScore = document.getElementById('confidence-score');
    const metaUrl = document.getElementById('meta-url');
    const metaCleaned = document.getElementById('meta-cleaned');
    
    // Tabs
    const tabButtons = document.querySelectorAll('.tab-btn');
    const tabContents = document.querySelectorAll('.tab-content');
    const placeholderFeatures = document.getElementById('placeholder-features');
    const featuresList = document.getElementById('features-list');

    // --- Tab Switching Logic ---
    tabButtons.forEach(button => {
        button.addEventListener('click', () => {
            const targetTab = button.getAttribute('data-tab');
            
            // Remove active from all buttons & contents
            tabButtons.forEach(btn => btn.classList.remove('active'));
            tabContents.forEach(content => content.classList.remove('active'));
            
            // Add active to current
            button.classList.add('active');
            document.getElementById(targetTab).classList.add('active');
        });
    });

    // Helper: Add log row to terminal
    function addTerminalLog(text, type = 'info') {
        const time = new Date().toLocaleTimeString();
        const row = document.createElement('div');
        row.className = 'terminal-log-row';
        row.innerHTML = `
            <span class="log-time">[${time}]</span>
            <span class="log-text ${type}">${text}</span>
        `;
        terminalLogs.appendChild(row);
        terminalLogs.scrollTop = terminalLogs.scrollHeight;
    }

    // Helper: Sleep utility for animations
    const sleep = (ms) => new Promise(resolve => setTimeout(resolve, ms));

    // --- Form Submit: Threat Scan Orchestration ---
    form.addEventListener('submit', async (e) => {
        e.preventDefault();
        
        const rawUrl = urlInput.value.trim();
        if (!rawUrl) return;

        // Reset panels
        terminalLogs.innerHTML = '';
        terminalPanel.classList.remove('hidden');
        resultPanel.classList.add('hidden');
        featuresList.classList.add('hidden');
        placeholderFeatures.classList.remove('hidden');
        
        // Disable search button
        scanBtn.disabled = true;
        scanBtn.style.opacity = '0.6';

        // Start animation and fetching in parallel
        addTerminalLog('🛡️ Shield core system initialized.', 'success');
        await sleep(150);
        addTerminalLog(`📡 Target URL acquired: "${rawUrl}"`, 'info');
        await sleep(200);
        addTerminalLog('🔍 Parsing URL syntax and domain details...', 'info');
        
        let apiData = null;
        let apiError = null;

        // Fire API request
        const apiPromise = fetch('/api/analyze', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json'
            },
            body: JSON.stringify({ url: rawUrl })
        })
        .then(response => {
            if (!response.ok) {
                throw new Error('API server returned error status');
            }
            return response.json();
        })
        .then(data => {
            apiData = data;
        })
        .catch(err => {
            apiError = err.message;
        });

        await sleep(250);
        addTerminalLog('📊 Extracting 14 lexical feature characteristics...', 'info');
        await sleep(200);
        
        // Wait for API call if not completed
        await apiPromise;

        if (apiError) {
            addTerminalLog(`❌ Scan failed: ${apiError}`, 'error');
            scanBtn.disabled = false;
            scanBtn.style.opacity = '1';
            return;
        }

        // Show mock logs indicating feature analysis values
        if (apiData) {
            addTerminalLog(`⚙️ Feature [url_length]: ${apiData.features.url_length.value} characters extracted.`, 'info');
            await sleep(150);
            
            const isIp = apiData.features.ip_address.value;
            if (isIp === 'Yes') {
                addTerminalLog('⚠️ Alert: IP address domain format detected!', 'warning');
                await sleep(150);
            }
            
            addTerminalLog('🤖 Feeding feature vector to Random Forest Classifier...', 'info');
            await sleep(200);
            addTerminalLog('🌳 Resolving split paths across 100 decision trees...', 'info');
            await sleep(200);
            addTerminalLog('✅ Inference complete. Formulating security classification...', 'success');
            await sleep(150);
        }

        // Complete terminal sequence
        addTerminalLog('📊 Report successfully outputted to Security Dashboard.', 'success');
        
        // Re-enable search button
        scanBtn.disabled = false;
        scanBtn.style.opacity = '1';

        // Render Results
        renderResults(apiData);
    });

    // --- Render Results to Panels ---
    function renderResults(data) {
        // 1. Text metadata
        metaUrl.textContent = data.url;
        metaCleaned.textContent = data.cleaned_url;
        confidenceScore.textContent = `${data.confidence}%`;
        
        // 2. Verdict formatting
        statusVerdict.textContent = data.result === 'Phishing' ? 'SUSPICIOUS / PHISHING' : 'SECURE / LEGITIMATE';
        if (data.result === 'Phishing') {
            statusVerdict.className = 'status-verdict phishing';
        } else {
            statusVerdict.className = 'status-verdict safe';
        }
        
        // 3. Risk Score calculation & gauge animation
        // Risk is directly confidence if phishing, or (100 - confidence) if safe
        let riskScore = 0;
        if (data.result === 'Phishing') {
            riskScore = Math.max(50, Math.round(data.confidence)); // Phishing risk is high
        } else {
            riskScore = Math.min(45, Math.round(100 - data.confidence)); // Safe risk is low
        }
        
        riskPercentage.textContent = `${riskScore}%`;
        
        // Animate circular progress gauge
        // Circumference of r=50 circle is 2 * PI * 50 = 314
        const circumference = 314;
        const offset = circumference - (riskScore / 100) * circumference;
        
        // Set stroke color based on risk score
        if (riskScore >= 70) {
            gaugeFill.style.stroke = 'var(--neon-red)';
            gaugeFill.style.filter = 'drop-shadow(0 0 4px var(--neon-red))';
        } else if (riskScore >= 40) {
            gaugeFill.style.stroke = 'var(--neon-yellow)';
            gaugeFill.style.filter = 'drop-shadow(0 0 4px var(--neon-yellow))';
        } else {
            gaugeFill.style.stroke = 'var(--neon-green)';
            gaugeFill.style.filter = 'drop-shadow(0 0 4px var(--neon-green))';
        }
        
        gaugeFill.style.strokeDashoffset = offset;

        // 4. Heuristic Breakdown Table
        featuresList.innerHTML = '';
        
        // Map backend features dictionary to items
        const featureKeys = Object.keys(data.features);
        
        featureKeys.forEach(key => {
            const feat = data.features[key];
            const item = document.createElement('div');
            item.className = 'feat-item';
            
            // Format nice feature names
            const prettyName = key.replace(/_/g, ' ');
            
            // Badge text & color
            let badgeClass = 'success';
            let badgeText = 'SECURE';
            if (feat.status === 'danger') {
                badgeClass = 'danger';
                badgeText = 'SUSPICIOUS';
            } else if (feat.status === 'warning') {
                badgeClass = 'warning';
                badgeText = 'WARNING';
            }
            
            item.innerHTML = `
                <div class="feat-status-badge ${badgeClass}">${badgeText}</div>
                <div class="feat-details">
                    <div class="feat-title-row">
                        <span class="feat-name">${prettyName}</span>
                        <span class="feat-val-indicator">Val: ${feat.value}</span>
                    </div>
                    <div class="feat-desc">${feat.desc}</div>
                </div>
            `;
            featuresList.appendChild(item);
        });

        // Toggle panel visibilities
        placeholderFeatures.classList.add('hidden');
        featuresList.classList.remove('hidden');
        resultPanel.classList.remove('hidden');

        // Automatically switch to Heuristics tab on display
        const featuresTabBtn = document.querySelector('.tab-btn[data-tab="features-tab"]');
        if (featuresTabBtn) {
            featuresTabBtn.click();
        }
    }
});
