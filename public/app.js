// public/app.js
(function () {
  // --- APPLICATION STATE ---
  let scans = window.INITIAL_SCANS || [];
  let activeScanId = scans.length > 0 ? scans[0].id : null;
  let selectedNode = null;
  let session = { username: "Admin_Security", role: "Admin" }; // default session
  
  // Filters
  let searchQuery = "";
  let osFilter = "";
  let riskFilter = "";
  
  // Active states
  let isScanning = false;
  let scanProgress = 0;
  let scanProgressText = "";
  let scanIntervalTimer = null;
  
  let isGeneratingAi = false;
  let executiveSummary = "";
  let aiRecommendations = [];
  
  // Theme state
  let theme = localStorage.getItem("theme") || "dark";
  
  // Map pan & zoom
  let zoom = 1;
  let pan = { x: 0, y: 0 };
  let isDragging = false;
  let dragStart = { x: 0, y: 0 };

  // Rogue / alert parameters
  let showRogueAlert = false;
  let rogueDeviceDetail = null;
  let monitoredAlerts = [];
  let emailAlertAddress = "";
  let emailAlertSaved = false;
  let periodicScanInterval = "Off";
  let periodicTimer = null;
  
  // Details sidebar tab
  let detailsActiveTab = "ports";

  // System Logs
  let logs = [
    { id: "log_1", timestamp: new Date().toISOString(), level: "info", message: "Security auditing module loaded." },
    { id: "log_2", timestamp: new Date().toISOString(), level: "info", message: "Simulated Nmap Scripting Engine (NSE) initialized." }
  ];

  // Chart.js references
  let riskChartInstance = null;
  let typeChartInstance = null;
  let hostChartInstance = null;

  // Selected preset checklist for NSE
  let selectedNseScripts = ["default", "http-title", "ftp-anon", "ssh-hostkey"];

  const NSE_PRESETS = [
    { id: "default", label: "Default Scripts" },
    { id: "http-title", label: "HTTP Title Grab" },
    { id: "ftp-anon", label: "FTP Anonymous Auth" },
    { id: "ssh-hostkey", label: "SSH Fingerprints" },
    { id: "ssl-cert", label: "SSL Certification" },
    { id: "smb-vuln", label: "SMB Weaknesses" },
    { id: "dns-brute", label: "DNS Subdomains" },
    { id: "version-sec", label: "CVE Correlation" }
  ];

  // --- INITIALIZATION ---
  window.addEventListener("DOMContentLoaded", () => {
    initTheme();
    renderAuthArea();
    renderNseCheckboxes();
    updateScansHistoryList();
    addLog("info", "Interface rendered successfully.");
    
    // Set up UI Event Listeners
    setupEventListeners();
    
    // Initial Render
    syncActiveScanData();
  });

  // --- THEME ---
  function initTheme() {
    if (theme === "dark") {
      document.documentElement.classList.add("dark");
    } else {
      document.documentElement.classList.remove("dark");
    }
    updateThemeButtonUI();
  }

  function toggleTheme() {
    theme = theme === "dark" ? "light" : "dark";
    localStorage.setItem("theme", theme);
    initTheme();
    syncActiveScanData(); // redraw components with theme variables
  }

  function updateThemeButtonUI() {
    const sunIcon = document.getElementById("theme-sun-icon");
    const moonIcon = document.getElementById("theme-moon-icon");
    if (theme === "dark") {
      sunIcon.classList.remove("hidden");
      moonIcon.classList.add("hidden");
    } else {
      sunIcon.classList.add("hidden");
      moonIcon.classList.remove("hidden");
    }
  }

  // --- LOGGING ---
  function addLog(level, message) {
    const log = {
      id: `log_${Date.now()}_${Math.random().toString(36).substr(2, 5)}`,
      timestamp: new Date().toISOString(),
      level,
      message
    };
    logs.unshift(log);
    renderLogs();
  }

  function renderLogs() {
    const terminal = document.getElementById("logs-terminal");
    if (!terminal) return;
    if (logs.length === 0) {
      terminal.innerHTML = `<span class="text-slate-500">No events registered. Initiate a network scan...</span>`;
      return;
    }
    terminal.innerHTML = logs.map(log => {
      const time = new Date(log.timestamp).toLocaleTimeString();
      let badgeClass = "bg-slate-200 text-slate-650 dark:bg-slate-800 dark:text-slate-400";
      let textClass = "text-slate-700 dark:text-slate-350";
      if (log.level === "error") {
        badgeClass = "bg-rose-500/15 text-rose-600 dark:text-rose-400";
        textClass = "text-rose-700 dark:text-rose-300";
      } else if (log.level === "warning") {
        badgeClass = "bg-amber-500/15 text-amber-600 dark:text-amber-400";
        textClass = "text-amber-700 dark:text-amber-300";
      }
      return `
        <div class="flex items-start gap-2.5 leading-relaxed">
          <span class="text-slate-550 shrink-0">[${time}]</span>
          <span class="font-bold shrink-0 uppercase tracking-wide text-[9px] px-1.5 py-0.5 rounded ${badgeClass}">
            ${log.level}
          </span>
          <span class="${textClass}">${log.message}</span>
        </div>
      `;
    }).join("");
  }

  // --- AUTHENTICATION ---
  function renderAuthArea() {
    const authArea = document.getElementById("auth-area");
    if (!authArea) return;

    if (session) {
      authArea.innerHTML = `
        <div class="flex items-center gap-3 bg-slate-100 border-slate-200 dark:bg-[#0a0a0c] dark:border-slate-800 border px-3.5 py-1.5 rounded-xl">
          <div class="flex flex-col text-right">
            <span class="text-xs font-bold text-slate-800 dark:text-slate-200">${session.username}</span>
            <span class="text-[10px] font-mono font-semibold text-cyan-600 dark:text-cyan-400 uppercase tracking-wider">${session.role} PRIVILEGES</span>
          </div>
          <div class="p-1.5 bg-cyan-50 text-cyan-600 dark:bg-cyan-500/15 dark:text-cyan-400 rounded-lg">
            <i data-lucide="user-check" class="w-4 h-4"></i>
          </div>
          <button id="logout-btn" class="p-1.5 text-slate-400 hover:text-rose-600 hover:bg-slate-200/50 dark:hover:text-rose-400 dark:hover:bg-[#0f0f12] rounded-lg transition" title="De-authorize Session">
            <i data-lucide="log-out" class="w-4 h-4"></i>
          </button>
        </div>
      `;
      document.getElementById("logout-btn").addEventListener("click", handleLogout);
    } else {
      authArea.innerHTML = `
        <form id="login-form" class="flex items-center gap-2">
          <input type="text" id="username-input" placeholder="Operator Username..." required class="bg-slate-100 border-slate-200 text-slate-850 placeholder-slate-450 dark:bg-[#0a0a0c] dark:border-slate-800 dark:text-slate-200 dark:placeholder-slate-650 border rounded-xl px-3 py-1.5 text-xs outline-none">
          <button type="submit" class="bg-cyan-600 hover:bg-cyan-500 text-white text-xs font-bold px-3 py-1.5 rounded-xl transition shadow-md">
            Authorize
          </button>
          <span id="login-error" class="text-[10px] text-rose-500 font-mono"></span>
        </form>
      `;
      document.getElementById("login-form").addEventListener("submit", handleLoginSubmit);
    }
    lucide.createIcons();
  }

  function handleLoginSubmit(e) {
    e.preventDefault();
    const usernameInput = document.getElementById("username-input").value.trim();
    const errorSpan = document.getElementById("login-error");
    if (!usernameInput) {
      errorSpan.textContent = "Provide Operator Handle";
      return;
    }
    session = {
      username: usernameInput,
      role: usernameInput.toLowerCase().includes("admin") ? "Admin" : "User"
    };
    addLog("info", `Operator authorized: ${session.username} (${session.role})`);
    renderAuthArea();
  }

  function handleLogout() {
    addLog("warning", "De-authorized operators access key.");
    session = null;
    renderAuthArea();
  }

  // --- NSE CHECKBOXES ---
  function renderNseCheckboxes() {
    const container = document.getElementById("nse-checkboxes");
    if (!container) return;
    container.innerHTML = NSE_PRESETS.map(preset => {
      const isChecked = selectedNseScripts.includes(preset.id) ? "checked" : "";
      return `
        <label class="flex items-center gap-2 bg-slate-50 border-slate-200/80 text-slate-700 hover:border-slate-300 dark:bg-[#0a0a0c]/40 dark:border-slate-800/80 dark:text-slate-300 dark:hover:border-slate-700 border px-3 py-2 rounded-xl text-xs transition cursor-pointer select-none">
          <input type="checkbox" value="${preset.id}" ${isChecked} class="nse-script-checkbox rounded accent-cyan-600 bg-transparent border-slate-300 focus:ring-0">
          <span>${preset.label}</span>
        </label>
      `;
    }).join("");

    // Add triggers
    document.querySelectorAll(".nse-script-checkbox").forEach(cb => {
      cb.addEventListener("change", (e) => {
        const val = e.target.value;
        if (e.target.checked) {
          if (!selectedNseScripts.includes(val)) selectedNseScripts.push(val);
        } else {
          selectedNseScripts = selectedNseScripts.filter(s => s !== val);
        }
      });
    });
  }

  // --- SCANS HISTORY REGISTRY ---
  function updateScansHistoryList() {
    const list = document.getElementById("scans-history-list");
    if (!list) return;
    if (scans.length === 0) {
      list.innerHTML = `<span class="text-xs text-slate-500 p-2">No scans recorded</span>`;
      return;
    }

    list.innerHTML = scans.map(s => {
      const isActive = s.id === activeScanId;
      const ringClass = isActive 
        ? "bg-cyan-50 border-cyan-300 text-cyan-800 dark:bg-cyan-950/20 dark:border-cyan-500/40 dark:text-cyan-100" 
        : "bg-white border-slate-200 hover:border-slate-300 text-slate-700 shadow-sm dark:bg-[#0a0a0c]/40 dark:border-slate-800/80 dark:hover:border-slate-700 dark:text-slate-300";
      const time = new Date(s.timestamp).toLocaleTimeString();
      return `
        <div data-scan-id="${s.id}" class="history-item flex items-center justify-between p-2 rounded-xl border transition cursor-pointer ${ringClass}">
          <div class="flex flex-col">
            <span class="text-xs font-bold">${s.targetRange}</span>
            <span class="text-[9px] text-slate-500 font-mono">${time} (${s.scanType} Mode)</span>
          </div>
          <span class="text-[9px] font-mono font-bold bg-slate-100 border-slate-200 text-slate-650 dark:bg-[#0f0f12] dark:border-slate-800 dark:text-slate-400 border px-1.5 py-0.5 rounded">
            ${s.nodes.length} nodes
          </span>
        </div>
      `;
    }).join("");

    // Add select listeners
    document.querySelectorAll(".history-item").forEach(item => {
      item.addEventListener("click", () => {
        const id = item.getAttribute("data-scan-id");
        activeScanId = id;
        selectedNode = null;
        updateScansHistoryList();
        syncActiveScanData();
      });
    });
  }

  // --- DATA SYNCHRONIZATION ---
  function getActiveScan() {
    return scans.find(s => s.id === activeScanId) || scans[0];
  }

  function getFilteredNodes(activeScan) {
    if (!activeScan) return [];
    return activeScan.nodes.filter(node => {
      // Search matches
      const matchSearch = 
        node.ip.includes(searchQuery) || 
        node.hostname.toLowerCase().includes(searchQuery.toLowerCase()) ||
        node.mac.toLowerCase().includes(searchQuery.toLowerCase());
      
      // OS match
      const matchOs = !osFilter || node.os.toLowerCase().includes(osFilter.toLowerCase());
      
      // Risk match
      const matchRisk = !riskFilter || node.riskLevel === riskFilter;

      return matchSearch && matchOs && matchRisk;
    });
  }

  function syncActiveScanData() {
    const activeScan = getActiveScan();
    if (!activeScan) return;

    // Title Updates
    document.getElementById("active-scan-range-title").textContent = activeScan.targetRange;
    document.getElementById("active-scan-time-title").textContent = new Date(activeScan.timestamp).toLocaleString();

    // Populate Filters
    populateOsFilterDropdown(activeScan);

    // Filter nodes
    const filteredNodes = getFilteredNodes(activeScan);

    // Sync KPIs
    updateKPIs(filteredNodes);

    // Scan Comparison Banner
    renderComparisonBanner();

    // Render interactive map SVG
    renderTopologyMap(filteredNodes);

    // Update details panel
    renderDetailsPanel();

    // Redraw charts
    drawCharts(filteredNodes);

    // Sync AI Panel
    renderAiReport();
  }

  function populateOsFilterDropdown(activeScan) {
    const osSelect = document.getElementById("os-filter");
    if (!osSelect) return;
    const currentVal = osFilter;
    const osSet = new Set();
    activeScan.nodes.forEach(n => { if (n.os) osSet.add(n.os); });
    
    let html = `<option value="">Filter Operating System</option>`;
    osSet.forEach(os => {
      const selected = os === currentVal ? "selected" : "";
      html += `<option value="${os}" ${selected}>${os}</option>`;
    });
    osSelect.innerHTML = html;
  }

  function updateKPIs(nodes) {
    const total = nodes.length;
    const online = nodes.filter(n => n.status === "online").length;
    const latencySum = nodes.reduce((acc, n) => acc + n.latency, 0);
    const avgLatency = Math.round((latencySum / (total || 1)) * 10) / 10;
    const openPorts = nodes.reduce((acc, n) => acc + n.openPorts.length, 0);
    const vulns = nodes.reduce((acc, n) => acc + n.vulnerabilities.length, 0);
    const highRisk = nodes.filter(n => n.riskLevel === "High").length;

    document.getElementById("kpi-total-nodes").textContent = `${total} Nodes`;
    document.getElementById("kpi-online-nodes").textContent = `${online} Alive`;
    document.getElementById("kpi-avg-latency").textContent = `${avgLatency} ms`;
    document.getElementById("kpi-open-ports").textContent = `${openPorts} Services`;
    document.getElementById("kpi-vulnerabilities").textContent = `${vulns} CVEs`;
    document.getElementById("kpi-high-risk").textContent = `${highRisk} Threat`;
  }

  function renderComparisonBanner() {
    const banner = document.getElementById("changes-banner");
    const newContainer = document.getElementById("new-hosts-container");
    const newIps = document.getElementById("new-hosts-ips");
    const remContainer = document.getElementById("removed-hosts-container");
    const remIps = document.getElementById("removed-hosts-ips");

    if (scans.length < 2) {
      banner.classList.add("hidden");
      return;
    }

    const current = scans[0];
    const previous = scans[1];

    const currentIps = current.nodes.map(n => n.ip);
    const previousIps = previous.nodes.map(n => n.ip);

    const newlyAdded = current.nodes.filter(n => !previousIps.includes(n.ip));
    const removed = previous.nodes.filter(n => !currentIps.includes(n.ip));

    if (newlyAdded.length > 0 || removed.length > 0) {
      banner.classList.remove("hidden");
      
      if (newlyAdded.length > 0) {
        newContainer.classList.remove("hidden");
        newIps.textContent = newlyAdded.map(n => n.ip).join(", ");
      } else {
        newContainer.classList.add("hidden");
      }

      if (removed.length > 0) {
        remContainer.classList.remove("hidden");
        remIps.textContent = removed.map(n => n.ip).join(", ");
      } else {
        remContainer.classList.add("hidden");
      }
    } else {
      banner.classList.add("hidden");
    }
  }

  // --- INTERACTIVE TOPOLOGY MAP RENDERING ---
  function renderTopologyMap(nodes) {
    const viewport = document.getElementById("topology-viewport");
    const svg = document.getElementById("topology-svg");
    const nodesContainer = document.getElementById("topology-nodes-container");
    const grid = document.getElementById("topology-grid");

    if (!viewport || !svg || !nodesContainer) return;

    // Apply viewport transform (zoom & pan)
    viewport.style.transform = `translate(${pan.x}px, ${pan.y}px) scale(${zoom})`;
    grid.style.transform = `translate(${pan.x}px, ${pan.y}px) scale(${zoom})`;
    grid.style.backgroundImage = theme === "light" 
      ? "radial-gradient(#cbd5e1 1.2px, transparent 1.2px)" 
      : "radial-gradient(#1e293b 1.2px, transparent 1.2px)";

    const centerX = 380;
    const centerY = 280;
    const radius = 220;

    // 1. Render SVG structures
    let svgHtml = `
      <!-- Subnet boundary dashed circle -->
      <circle cx="${centerX}" cy="${centerY}" r="${radius + 40}" class="fill-none stroke-dashed ${theme === 'light' ? 'stroke-slate-350' : 'stroke-slate-800/40'}" stroke-width="1.5" stroke-dasharray="4 4" />
      <text x="${centerX}" y="${centerY - radius - 50}" text-anchor="middle" class="${theme === 'light' ? 'fill-slate-500' : 'fill-slate-600'} text-[10px] font-mono font-semibold tracking-wider uppercase">
        LAN SUBNET ZONE
      </text>

      <!-- Central Gateway Hub node -->
      <circle cx="${centerX}" cy="${centerY}" r="32" class="fill-cyan-500/10 ${theme === 'light' ? 'stroke-cyan-500/30' : 'stroke-cyan-500/40'}" stroke-width="2" />
      <circle cx="${centerX}" cy="${centerY}" r="8" class="fill-cyan-500" />
    `;

    // Connections & Motion signals
    nodes.forEach((node, index) => {
      const angle = (index * 2 * Math.PI) / nodes.length;
      const nodeX = centerX + radius * Math.cos(angle);
      const nodeY = centerY + radius * Math.sin(angle);
      const isSelected = selectedNode && selectedNode.id === node.id;

      // Color scheme based on risks
      let strokeColor = theme === "light" ? "#cbd5e1" : "#1e293b";
      if (isSelected) {
        strokeColor = "#06b6d4"; // cyan-500
      } else if (node.riskLevel === "High") {
        strokeColor = theme === "light" ? "#fecdd3" : "#4c0519"; // rose
      } else if (node.riskLevel === "Medium") {
        strokeColor = theme === "light" ? "#fef3c7" : "#451a03"; // amber
      }

      svgHtml += `
        <g id="edge-${node.id}">
          ${isSelected ? `<line x1="${centerX}" y1="${centerY}" x2="${nodeX}" y2="${nodeY}" stroke="#06b6d4" stroke-width="6" class="opacity-20" />` : ""}
          <line x1="${centerX}" y1="${centerY}" x2="${nodeX}" y2="${nodeY}" stroke="${strokeColor}" stroke-width="1.5" class="transition-colors duration-200" />
          
          <!-- Animated motion dot signal -->
          <circle r="3" fill="#22d3ee">
            <animateMotion path="M ${centerX} ${centerY} L ${nodeX} ${nodeY}" dur="${Math.max(1, node.latency / 3.2)}s" repeatCount="indefinite" />
          </circle>
        </g>
      `;
    });

    svg.innerHTML = svgHtml;

    // Gateway Map Center Label overlay HTML
    let nodesHtml = `
      <div class="absolute -translate-x-1/2 -translate-y-1/2 flex flex-col items-center" style="left: ${centerX}px; top: ${centerY}px;">
        <div class="bg-white border-slate-200 text-cyan-850 dark:bg-[#0f0f12] dark:border-cyan-500/40 dark:text-cyan-100 border px-2.5 py-1 rounded-full flex items-center gap-1.5 shadow-xl">
          <i data-lucide="compass" class="w-3.5 h-3.5 text-cyan-500 animate-spin" style="animation-duration: 8s"></i>
          <span class="text-[10px] font-semibold font-mono">MAP CENTER</span>
        </div>
      </div>
    `;

    // 2. Render absolute DOM nodes (device items)
    nodes.forEach((node, index) => {
      const angle = (index * 2 * Math.PI) / nodes.length;
      const nodeX = centerX + radius * Math.cos(angle);
      const nodeY = centerY + radius * Math.sin(angle);
      const isSelected = selectedNode && selectedNode.id === node.id;

      let ringColor = theme === "light" 
        ? "border-slate-200 bg-white text-slate-700 hover:border-slate-350 shadow-sm" 
        : "border-slate-800 bg-[#0f0f12] text-slate-300 hover:border-slate-700";
      
      let statusDot = node.status === "online" ? "bg-emerald-500" : "bg-slate-500";

      if (isSelected) {
        ringColor = theme === "light"
          ? "border-cyan-500 bg-cyan-50 text-cyan-800 ring-2 ring-cyan-500/20 shadow-md"
          : "border-cyan-500 bg-cyan-950/40 text-cyan-200 ring-2 ring-cyan-500/20";
      } else if (node.riskLevel === "High") {
        ringColor = theme === "light"
          ? "border-rose-400 bg-rose-50 text-rose-805 hover:border-rose-500 shadow-sm"
          : "border-rose-500 bg-rose-950/20 text-rose-300 hover:border-rose-400";
      } else if (node.riskLevel === "Medium") {
        ringColor = theme === "light"
          ? "border-amber-400 bg-amber-50 text-amber-805 hover:border-amber-500 shadow-sm"
          : "border-amber-500 bg-amber-950/20 text-amber-300 hover:border-amber-400";
      }

      // Icon mapper
      let icon = "cpu";
      if (node.deviceType === "Router") icon = "router";
      else if (node.deviceType === "Server") icon = "server";
      else if (node.deviceType === "Printer") icon = "printer";
      else if (node.deviceType === "IoT") icon = "radio";
      else if (node.deviceType === "Mobile") icon = "smartphone";
      else if (node.deviceType === "PC") icon = "pc-case";

      nodesHtml += `
        <div class="absolute -translate-x-1/2 -translate-y-1/2 pointer-events-auto" style="left: ${nodeX}px; top: ${nodeY}px;">
          <div data-node-id="${node.id}" class="map-node relative flex flex-col items-center justify-center w-13 h-13 rounded-2xl border transition-all duration-200 cursor-pointer shadow-md ${ringColor}">
            <!-- status dot -->
            <span class="absolute -top-1 -right-1 w-3 h-3 rounded-full border border-slate-50 dark:border-slate-950 ${statusDot}"></span>
            
            <!-- Lucide icon -->
            <i data-lucide="${icon}" class="w-5.5 h-5.5"></i>

            <!-- Vulnerability danger tag -->
            ${node.vulnerabilities.length > 0 ? `
              <span class="absolute -bottom-1 -right-1 bg-amber-500 text-slate-950 p-0.5 rounded-full" title="${node.vulnerabilities.length} vulnerabilities">
                <i data-lucide="alert-triangle" class="w-2.5 h-2.5" style="stroke-width: 3"></i>
              </span>
            ` : ""}
          </div>

          <!-- Label -->
          <div class="absolute left-1/2 -translate-x-1/2 top-15 flex flex-col items-center ${theme === 'light' ? 'bg-white/95 border-slate-205 text-slate-800' : 'bg-[#0f0f12]/90 border-slate-800/80 text-slate-200'} border px-2 py-0.5 rounded-md min-w-[100px] text-center pointer-events-none shadow-md backdrop-blur-sm">
            <span class="text-[9.5px] font-medium truncate max-w-[85px]">${node.hostname || "Device"}</span>
            <span class="text-[8px] text-slate-500 dark:text-slate-450 font-mono">${node.ip}</span>
          </div>
        </div>
      `;
    });

    nodesContainer.innerHTML = nodesHtml;

    // Attach click events on nodes
    document.querySelectorAll(".map-node").forEach(nodeEl => {
      nodeEl.addEventListener("click", () => {
        const id = nodeEl.getAttribute("data-node-id");
        const activeScan = getActiveScan();
        selectedNode = activeScan.nodes.find(n => n.id === id);
        syncActiveScanData();
      });
    });

    // Re-create icons
    lucide.createIcons();
  }

  // --- DETAILS PANEL RENDERING ---
  function renderDetailsPanel() {
    const emptyState = document.getElementById("details-empty-state");
    const activePanel = document.getElementById("details-active-panel");

    if (!selectedNode) {
      emptyState.classList.remove("hidden");
      activePanel.classList.add("hidden");
      return;
    }

    emptyState.classList.add("hidden");
    activePanel.classList.remove("hidden");

    // Static textual data
    document.getElementById("panel-device-name").textContent = selectedNode.hostname || "Device Panel";
    document.getElementById("panel-device-ip").textContent = selectedNode.ip;
    document.getElementById("panel-device-type").textContent = selectedNode.deviceType;
    document.getElementById("panel-vendor").textContent = selectedNode.vendor || "Generic Device";
    document.getElementById("panel-os").textContent = selectedNode.os || "Undetected / IoT";
    document.getElementById("panel-mac").textContent = selectedNode.mac || "FF:FF:FF:FF:FF:FF";
    document.getElementById("panel-latency").querySelector("span").textContent = `${selectedNode.latency} ms`;

    // Risk indicator config
    const icon = document.getElementById("panel-risk-icon");
    const bar = document.getElementById("panel-risk-bar");
    const label = document.getElementById("panel-risk-label");

    bar.className = "h-full transition-all duration-300";
    label.className = "text-xs font-mono font-bold px-2 py-0.5 rounded";

    if (selectedNode.riskLevel === "High") {
      icon.className = "w-4 h-4 text-rose-500";
      bar.classList.add("bg-rose-500");
      label.classList.add("bg-rose-500/15", "text-rose-600");
    } else if (selectedNode.riskLevel === "Medium") {
      icon.className = "w-4 h-4 text-amber-500";
      bar.classList.add("bg-amber-500");
      label.classList.add("bg-amber-500/15", "text-amber-600");
    } else {
      icon.className = "w-4 h-4 text-cyan-500";
      bar.classList.add("bg-cyan-500");
      label.classList.add("bg-cyan-500/15", "text-cyan-600");
    }
    bar.style.width = `${selectedNode.riskScore}%`;
    label.textContent = `${selectedNode.riskLevel} (${selectedNode.riskScore}/100)`;

    // Tab counts
    document.getElementById("tab-ports-count").textContent = selectedNode.openPorts.length;
    document.getElementById("tab-vulns-count").textContent = selectedNode.vulnerabilities.length;
    document.getElementById("tab-remedy-count").textContent = selectedNode.securityRecommendations.length;

    // Render tab contents
    renderActiveTabContent();
  }

  function renderActiveTabContent() {
    const box = document.getElementById("panel-tab-content");
    if (!box || !selectedNode) return;

    let html = "";
    const isLight = theme === "light";

    if (detailsActiveTab === "ports") {
      if (selectedNode.openPorts.length === 0) {
        html = `
          <div class="text-center py-8">
            <p class="text-xs text-slate-500 font-medium">No open ports discovered on this device</p>
          </div>
        `;
      } else {
        html = selectedNode.openPorts.map(p => `
          <div class="border rounded-xl p-3.5 flex flex-col gap-2.5 ${isLight ? 'bg-slate-50 border-slate-205' : 'bg-[#0a0a0c]/40 border-slate-800/80'} mb-3">
            <div class="flex items-center justify-between">
              <div class="flex items-center gap-2">
                <span class="text-xs font-mono font-bold ${isLight ? 'text-cyan-600 bg-cyan-50' : 'text-cyan-400 bg-cyan-950/35'} px-2 py-0.5 rounded">
                  ${p.port}/${p.protocol}
                </span>
                <span class="text-xs font-bold ${isLight ? 'text-slate-800' : 'text-slate-200'} uppercase tracking-wide">${p.service}</span>
              </div>
              <span class="text-[10px] text-slate-500 font-medium">Port Active</span>
            </div>

            <!-- Version -->
            <div class="flex items-start gap-2 text-[11px] ${isLight ? 'text-slate-600 bg-slate-100/50 border-slate-200/60' : 'text-slate-400 bg-[#0f0f12]/50 border-slate-800/60'} p-2 rounded-lg border">
              <i data-lucide="layers" class="w-3.5 h-3.5 text-slate-500 mt-0.5"></i>
              <span class="font-mono">Version: ${p.version || "Undetected banner"}</span>
            </div>

            <!-- Banner -->
            ${p.banner ? `
              <div class="flex flex-col gap-1">
                <span class="text-[9px] font-mono font-bold text-slate-500 uppercase">Banner Grab</span>
                <div class="font-mono text-[10px] ${isLight ? 'text-slate-650 bg-white border-slate-200' : 'text-slate-400 bg-[#0f0f12] border-slate-800/60'} border p-2 rounded-lg max-h-16 overflow-y-auto custom-scrollbar">
                  ${p.banner}
                </div>
              </div>
            ` : ""}

            <!-- NSE Outputs -->
            ${p.nseResults && p.nseResults.length > 0 ? `
              <div class="flex flex-col gap-1.5 mt-1.5 border-t ${isLight ? 'border-slate-200' : 'border-slate-800/60'} pt-2.5">
                <span class="text-[9px] font-mono font-bold text-emerald-600 uppercase tracking-wider flex items-center gap-1">
                  <i data-lucide="terminal" class="w-3 h-3"></i> Nmap NSE Script Analysis
                </span>
                ${p.nseResults.map(nse => `
                  <div class="border ${isLight ? 'bg-white border-emerald-100' : 'bg-[#0f0f12] border-emerald-950/40'} p-2.5 rounded-lg flex flex-col gap-1">
                    <span class="text-[10px] font-bold ${isLight ? 'text-emerald-600' : 'text-emerald-400'}">${nse.scriptId}</span>
                    <pre class="text-[10px] ${isLight ? 'text-slate-700' : 'text-slate-350'} font-mono whitespace-pre-wrap leading-relaxed">${nse.output}</pre>
                  </div>
                `).join("")}
              </div>
            ` : ""}
          </div>
        `).join("");
      }
    } else if (detailsActiveTab === "vulns") {
      if (selectedNode.vulnerabilities.length === 0) {
        html = `
          <div class="text-center py-8 flex flex-col items-center gap-2">
            <i data-lucide="check-circle" class="w-6 h-6 text-emerald-500"></i>
            <p class="text-xs ${isLight ? 'text-slate-700' : 'text-slate-400'} font-medium">No vulnerable services detected</p>
            <p class="text-[10px] text-slate-500">Service configurations align with security baselines.</p>
          </div>
        `;
      } else {
        html = selectedNode.vulnerabilities.map(v => {
          let cardBg = isLight ? "bg-rose-50 border-rose-100" : "bg-rose-950/10 border-rose-900/40";
          let labelBg = isLight ? "bg-rose-100 text-rose-700" : "bg-rose-500/15 text-rose-400";
          if (v.severity === "Medium") {
            cardBg = isLight ? "bg-amber-50 border-amber-100" : "bg-amber-950/10 border-amber-900/40";
            labelBg = isLight ? "bg-amber-100 text-amber-700" : "bg-amber-500/15 text-amber-405";
          } else if (v.severity === "Low") {
            cardBg = isLight ? "bg-cyan-50 border-cyan-100" : "bg-cyan-950/10 dark:border-cyan-900/40";
            labelBg = isLight ? "bg-cyan-100 text-cyan-700" : "bg-cyan-500/15 text-cyan-400";
          }

          return `
            <div class="border rounded-xl p-3.5 flex flex-col gap-2.5 ${cardBg} mb-3">
              <div class="flex items-center justify-between">
                <span class="text-xs font-bold ${isLight ? 'text-slate-950' : 'text-slate-100'}">${v.title}</span>
                <span class="text-[9px] font-mono font-bold px-1.5 py-0.5 rounded ${labelBg}">
                  ${v.severity} Severity
                </span>
              </div>

              <div class="flex items-center gap-2 text-[10px] font-mono text-slate-500">
                <span class="font-bold border px-1.5 py-0.5 rounded ${isLight ? 'bg-slate-100 text-rose-650 border-slate-205' : 'text-rose-400 bg-[#0f0f12]/80 border-slate-800'}">${v.id}</span>
                ${v.port ? `<span>Port: ${v.port} (${v.service})</span>` : ""}
              </div>

              <p class="text-xs ${isLight ? 'text-slate-700 bg-white border-slate-200' : 'text-slate-300 bg-[#0f0f12]/45 border-slate-800/40'} p-2 rounded-lg border">
                ${v.description}
              </p>

              ${v.solution ? `
                <div class="flex flex-col gap-1 mt-1">
                  <span class="text-[9px] font-mono font-bold text-emerald-600 uppercase">Resolution / Fix</span>
                  <p class="text-[11px] ${isLight ? 'text-emerald-800 bg-emerald-50 border-emerald-100' : 'text-emerald-300 bg-emerald-950/10 border-emerald-900/30'} border p-2 rounded-lg leading-relaxed">
                    ${v.solution}
                  </p>
                </div>
              ` : ""}
            </div>
          `;
        }).join("");
      }
    } else {
      // recommendations
      if (selectedNode.securityRecommendations.length === 0) {
        html = `
          <div class="text-center py-8">
            <p class="text-xs text-slate-500 font-medium">No administrative recommendations specified.</p>
          </div>
        `;
      } else {
        html = selectedNode.securityRecommendations.map(rec => `
          <div class="border rounded-xl p-3.5 flex gap-3 items-start ${isLight ? 'bg-slate-50 border-slate-205' : 'bg-[#0a0a0c]/40 border-slate-800/80'} mb-3">
            <div class="p-1 ${isLight ? 'bg-cyan-50 text-cyan-600' : 'bg-cyan-500/15 text-cyan-400'} rounded-lg mt-0.5 shrink-0">
              <i data-lucide="info" class="w-3.5 h-3.5"></i>
            </div>
            <p class="text-xs ${isLight ? 'text-slate-700' : 'text-slate-200'} leading-relaxed font-sans">${rec}</p>
          </div>
        `).join("");
      }
    }

    box.innerHTML = html;
    lucide.createIcons();
  }

  // --- CHART RENDERING (CHART.JS) ---
  function drawCharts(nodes) {
    const isLight = theme === "light";
    const textColor = isLight ? "#1e293b" : "#cbd5e1";
    const gridColor = isLight ? "#e2e8f0" : "#1e293b";

    // 1. Severity Distribution
    const riskCounts = { High: 0, Medium: 0, Low: 0 };
    nodes.forEach(n => { riskCounts[n.riskLevel]++; });

    const riskCtx = document.getElementById("risk-severity-chart");
    if (riskCtx) {
      if (riskChartInstance) riskChartInstance.destroy();
      riskChartInstance = new Chart(riskCtx, {
        type: "doughnut",
        data: {
          labels: ["High", "Medium", "Low"],
          datasets: [{
            data: [riskCounts.High, riskCounts.Medium, riskCounts.Low],
            backgroundColor: ["#f43f5e", "#f59e0b", "#06b6d4"],
            borderWidth: isLight ? 1 : 2,
            borderColor: isLight ? "#ffffff" : "#0f0f12"
          }]
        },
        options: {
          responsive: true,
          maintainAspectRatio: false,
          plugins: {
            legend: {
              position: "bottom",
              labels: { color: textColor, font: { size: 9, family: "Inter" } }
            }
          }
        }
      });
    }

    // 2. Device Type Census
    const typeCounts = {};
    nodes.forEach(n => {
      typeCounts[n.deviceType] = (typeCounts[n.deviceType] || 0) + 1;
    });

    const typeLabels = Object.keys(typeCounts);
    const typeValues = Object.values(typeCounts);
    const colorsMap = {
      High: '#f43f5e', Medium: '#f59e0b', Low: '#06b6d4',
      PC: '#6366f1', Router: '#14b8a6', Server: '#ec4899', Printer: '#a855f7', IoT: '#06b6d4', Unknown: '#64748b'
    };
    const typeColors = typeLabels.map(label => colorsMap[label] || "#64748b");

    const typeCtx = document.getElementById("device-census-chart");
    if (typeCtx) {
      if (typeChartInstance) typeChartInstance.destroy();
      typeChartInstance = new Chart(typeCtx, {
        type: "pie",
        data: {
          labels: typeLabels,
          datasets: [{
            data: typeValues,
            backgroundColor: typeColors,
            borderWidth: isLight ? 1 : 2,
            borderColor: isLight ? "#ffffff" : "#0f0f12"
          }]
        },
        options: {
          responsive: true,
          maintainAspectRatio: false,
          plugins: {
            legend: {
              position: "bottom",
              labels: { color: textColor, font: { size: 9, family: "Inter" } }
            }
          }
        }
      });
    }

    // 3. Top Critical Host Scores
    const sorted = [...nodes].sort((a, b) => b.riskScore - a.riskScore).slice(0, 5);
    const barLabels = sorted.map(n => n.hostname || n.ip);
    const barData = sorted.map(n => n.riskScore);
    const barColors = sorted.map(n => colorsMap[n.riskLevel] || "#06b6d4");

    const hostCtx = document.getElementById("critical-hosts-chart");
    if (hostCtx) {
      if (hostChartInstance) hostChartInstance.destroy();
      hostChartInstance = new Chart(hostCtx, {
        type: "bar",
        data: {
          labels: barLabels,
          datasets: [{
            label: "Risk Score",
            data: barData,
            backgroundColor: barColors,
            borderRadius: 4
          }]
        },
        options: {
          indexAxis: "y",
          responsive: true,
          maintainAspectRatio: false,
          plugins: {
            legend: { display: false }
          },
          scales: {
            x: {
              min: 0,
              max: 100,
              grid: { color: gridColor },
              ticks: { color: textColor, font: { size: 8 } }
            },
            y: {
              grid: { display: false },
              ticks: { color: textColor, font: { size: 8 } }
            }
          }
        }
      });
    }
  }

  // --- GEMINI AI THREAT MODEL ASSESSMENT REPORT ---
  function renderAiReport() {
    const container = document.getElementById("ai-report-body");
    if (!container) return;

    if (isGeneratingAi) {
      container.innerHTML = `
        <div class="flex flex-col items-center justify-center py-12 gap-3">
          <div class="w-8 h-8 border-4 border-cyan-500 border-t-transparent rounded-full animate-spin"></div>
          <p class="text-xs font-mono text-cyan-600 dark:text-cyan-400">Querying Gemini Threat Architect Model...</p>
        </div>
      `;
      return;
    }

    if (executiveSummary) {
      container.innerHTML = `
        <div class="grid grid-cols-1 lg:grid-cols-3 gap-6">
          <div class="bg-slate-50 border-slate-200 dark:bg-[#0a0a0c]/40 dark:border-slate-800/80 border p-5 rounded-xl flex flex-col gap-3">
            <span class="text-[10px] font-mono font-bold text-cyan-600 dark:text-cyan-400 uppercase tracking-wider">Security Trend Assessment</span>
            <p class="text-xs text-slate-700 dark:text-slate-300 leading-relaxed font-sans">${executiveSummary}</p>
          </div>
          <div class="bg-slate-50 border-slate-200 dark:bg-[#0a0a0c]/40 dark:border-slate-800/80 border p-5 rounded-xl flex flex-col gap-3 col-span-2">
            <span class="text-[10px] font-mono font-bold text-amber-600 dark:text-amber-500 uppercase tracking-wider">AI Prioritized Action Steps</span>
            <div class="flex flex-col gap-2.5">
              ${aiRecommendations.map((rec, idx) => `
                <div class="flex gap-2.5 items-start">
                  <span class="text-[10px] font-mono font-bold text-amber-705 bg-amber-100 border-amber-205 dark:text-amber-500 dark:bg-amber-500/10 dark:border-amber-500/20 px-1.5 py-0.5 rounded shrink-0">
                    0${idx + 1}
                  </span>
                  <p class="text-xs text-slate-700 dark:text-slate-300 leading-relaxed font-sans">${rec}</p>
                </div>
              `).join("")}
            </div>
          </div>
        </div>
      `;
    } else {
      container.innerHTML = `
        <div class="bg-transparent border border-dashed border-slate-300 dark:border-slate-800 p-8 rounded-xl text-center flex flex-col items-center justify-center">
          <i data-lucide="sparkles" class="w-6 h-6 text-slate-400 mb-2.5"></i>
          <p class="text-xs text-slate-500 font-medium">No intelligence analysis loaded.</p>
          <button id="trigger-ai-audit-btn" class="mt-3 border text-xs px-3.5 py-1.5 rounded-xl transition bg-slate-100 hover:bg-slate-200 border-slate-300 text-slate-700 font-semibold dark:bg-slate-800 dark:hover:bg-slate-700 dark:border-slate-700 dark:text-slate-300">
            Trigger AI Audit Run
          </button>
        </div>
      `;
      // attach trigger
      const triggerBtn = document.getElementById("trigger-ai-audit-btn");
      if (triggerBtn) {
        triggerBtn.addEventListener("click", () => fetchAiSecurityAnalysis());
      }
      lucide.createIcons();
    }
  }

  async function fetchAiSecurityAnalysis() {
    const activeScan = getActiveScan();
    if (!activeScan) return;
    isGeneratingAi = true;
    renderAiReport();
    addLog("info", "Requesting Gemini Threat model intelligence analysis...");

    try {
      const res = await fetch("/api/generate-recommendations", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ nodes: activeScan.nodes })
      });
      if (res.ok) {
        const data = await res.json();
        executiveSummary = data.summary || "";
        aiRecommendations = data.recommendations || [];
        addLog("info", "AI Security Report successfully compiled and integrated.");
      } else {
        throw new Error("AI Endpoint error");
      }
    } catch (err) {
      console.error(err);
      addLog("error", "AI report compiler timeout. Check Gemini API configuration.");
      // offline fallback
      executiveSummary = "This local threat audit shows structural vulnerability risks on subnet peripherals, specifically anonymous databases and cleartext administrative commands.";
      aiRecommendations = [
        "Construct an isolated VLAN for peripheral IoT systems and peripherals.",
        "Secure shell services enforcing key-based cryptography only, replacing Telnet.",
        "Establish automated endpoint configurations audit maps."
      ];
    } finally {
      isGeneratingAi = false;
      renderAiReport();
    }
  }

  // --- ACTIONS AND PROCESS CONTROLS ---
  function setupEventListeners() {
    // Theme toggle
    document.getElementById("theme-toggle-btn").addEventListener("click", toggleTheme);

    // Profile selector details toggles
    document.getElementById("scan-profile").addEventListener("change", (e) => {
      const container = document.getElementById("custom-flags-container");
      if (e.target.value === "Custom") {
        container.classList.remove("hidden");
      } else {
        container.classList.add("hidden");
      }
    });

    // Launch active network scan
    document.getElementById("launch-scan-btn").addEventListener("click", startScanningProcess);
    
    // Halt scan button
    document.getElementById("halt-scan-btn").addEventListener("click", haltScanningProcess);

    // Filters event triggers
    document.getElementById("search-query").addEventListener("input", (e) => {
      searchQuery = e.target.value;
      updateFilterButtonVis();
      syncActiveScanData();
    });

    document.getElementById("os-filter").addEventListener("change", (e) => {
      osFilter = e.target.value;
      updateFilterButtonVis();
      syncActiveScanData();
    });

    document.getElementById("risk-filter").addEventListener("change", (e) => {
      riskFilter = e.target.value;
      updateFilterButtonVis();
      syncActiveScanData();
    });

    document.getElementById("clear-filters-btn").addEventListener("click", () => {
      document.getElementById("search-query").value = "";
      document.getElementById("os-filter").value = "";
      document.getElementById("risk-filter").value = "";
      searchQuery = "";
      osFilter = "";
      riskFilter = "";
      updateFilterButtonVis();
      syncActiveScanData();
    });

    // Panning & Zoom controls topology
    document.getElementById("zoom-in-btn").addEventListener("click", () => {
      zoom = Math.min(zoom + 0.15, 2.5);
      renderTopologyMap(getFilteredNodes(getActiveScan()));
    });
    document.getElementById("zoom-out-btn").addEventListener("click", () => {
      zoom = Math.max(zoom - 0.15, 0.4);
      renderTopologyMap(getFilteredNodes(getActiveScan()));
    });
    document.getElementById("zoom-reset-btn").addEventListener("click", () => {
      zoom = 1;
      pan = { x: 0, y: 0 };
      renderTopologyMap(getFilteredNodes(getActiveScan()));
    });

    // Topology Canvas pan drag handles
    const canvas = document.getElementById("topology-canvas-container");
    canvas.addEventListener("mousedown", (e) => {
      if (e.target.closest(".map-node") || e.target.closest(".z-10")) return;
      isDragging = true;
      dragStart = { x: e.clientX - pan.x, y: e.clientY - pan.y };
      canvas.classList.add("cursor-grabbing");
    });
    window.addEventListener("mousemove", (e) => {
      if (!isDragging) return;
      pan = { x: e.clientX - dragStart.x, y: e.clientY - dragStart.y };
      renderTopologyMap(getFilteredNodes(getActiveScan()));
    });
    window.addEventListener("mouseup", () => {
      if (isDragging) {
        isDragging = false;
        canvas.classList.remove("cursor-grabbing");
      }
    });

    // Details sidebar tabs listeners
    document.getElementById("tab-ports-btn").addEventListener("click", (e) => switchDetailsTab("ports"));
    document.getElementById("tab-vulns-btn").addEventListener("click", (e) => switchDetailsTab("vulns"));
    document.getElementById("tab-remedy-btn").addEventListener("click", (e) => switchDetailsTab("recommendations"));
    
    // Close panel
    document.getElementById("close-panel-btn").addEventListener("click", () => {
      selectedNode = null;
      syncActiveScanData();
    });
    document.getElementById("clear-node-focus-btn").addEventListener("click", () => {
      selectedNode = null;
      syncActiveScanData();
    });

    // Alert dispatch setting save
    document.getElementById("save-email-btn").addEventListener("click", () => {
      const email = document.getElementById("alert-email").value.trim();
      if (email) {
        emailAlertAddress = email;
        emailAlertSaved = true;
        document.getElementById("email-alert-saved-indicator").classList.remove("hidden");
        addLog("info", `Saved alert dispatch target email routing to: ${emailAlertAddress}`);
      }
    });

    // Rogue alerts inspect button
    document.getElementById("inspect-rogue-btn").addEventListener("click", () => {
      if (rogueDeviceDetail) {
        selectedNode = rogueDeviceDetail;
        syncActiveScanData();
        document.getElementById("topology-section").scrollIntoView({ behavior: "smooth" });
      }
    });
    document.getElementById("dismiss-rogue-btn").addEventListener("click", () => {
      document.getElementById("rogue-banner").classList.add("hidden");
      showRogueAlert = false;
    });

    // Exporter buttons
    document.getElementById("export-pdf-btn").addEventListener("click", exportPDFReport);
    document.getElementById("export-csv-btn").addEventListener("click", exportCSVReport);
    document.getElementById("export-json-btn").addEventListener("click", exportJSONReport);
    document.getElementById("export-xml-btn").addEventListener("click", exportXMLReport);

    // AI audit triggers
    document.getElementById("refresh-ai-btn").addEventListener("click", () => fetchAiSecurityAnalysis());

    // Clear logs terminal
    document.getElementById("clear-logs-btn").addEventListener("click", () => {
      logs = [];
      renderLogs();
    });

    // Interval scheduling
    document.getElementById("auto-interval").addEventListener("change", (e) => {
      const val = e.target.value;
      periodicScanInterval = val;
      addLog("info", `Monitoring task scan schedules update: ${val}`);
      
      if (periodicTimer) clearInterval(periodicTimer);
      if (val !== "Off") {
        let ms = 5 * 60 * 1000; // 5 min default
        if (val === "1h") ms = 60 * 60 * 1000;
        else if (val === "Daily") ms = 24 * 60 * 60 * 1000;
        
        periodicTimer = setInterval(() => {
          if (!isScanning) {
            addLog("info", "Initiating scheduled monitoring sweep...");
            startScanningProcess();
          }
        }, ms);
      }
    });
  }

  function updateFilterButtonVis() {
    const btn = document.getElementById("clear-filters-btn");
    if (searchQuery || osFilter || riskFilter) {
      btn.classList.remove("hidden");
    } else {
      btn.classList.add("hidden");
    }
  }

  function switchDetailsTab(tabName) {
    detailsActiveTab = tabName;
    const btnPorts = document.getElementById("tab-ports-btn");
    const btnVulns = document.getElementById("tab-vulns-btn");
    const btnRemedy = document.getElementById("tab-remedy-btn");

    [btnPorts, btnVulns, btnRemedy].forEach(b => {
      b.className = "flex-1 py-3 text-[11px] font-medium border-b-2 border-transparent text-slate-400 dark:text-slate-400";
    });

    if (tabName === "ports") {
      btnPorts.className = "flex-1 py-3 text-[11px] font-medium border-b-2 border-cyan-500 text-cyan-600 bg-cyan-50/20";
    } else if (tabName === "vulns") {
      btnVulns.className = "flex-1 py-3 text-[11px] font-medium border-b-2 border-cyan-500 text-cyan-600 bg-cyan-50/20";
    } else {
      btnRemedy.className = "flex-1 py-3 text-[11px] font-medium border-b-2 border-cyan-500 text-cyan-600 bg-cyan-50/20";
    }

    renderActiveTabContent();
  }

  // --- ACTIVE SCAN PROCESS TIMERS ---
  async function startScanningProcess() {
    if (isScanning) return;

    // Check operator authority
    if (!session || session.role !== "Admin") {
      addLog("error", "Access Denied: Operators need Admin privileges to execute subnet commands.");
      alert("Unauthorized Access. Admin role validation is required to run scans.");
      return;
    }

    const range = document.getElementById("target-range").value.trim() || "192.168.1.1/24";
    const profile = document.getElementById("scan-profile").value;
    const customFlags = document.getElementById("custom-flags").value;

    isScanning = true;
    selectedNode = null;
    scanProgress = 5;
    scanProgressText = "Broadcasting ICMP discovery packets...";

    document.getElementById("launch-scan-btn").disabled = true;
    document.getElementById("halt-scan-btn").classList.remove("hidden");
    
    const wrapper = document.getElementById("scan-progress-wrapper");
    wrapper.classList.remove("hidden");
    updateProgressBarUI();

    addLog("info", `Launching sweep: ${range} using profile ${profile}`);

    // Progress simulation
    const stages = [
      { prg: 20, txt: "Discovered active hosts. Initializing TCP mapping..." },
      { prg: 45, txt: "Querying active service sockets & ports..." },
      { prg: 70, txt: "Compiling Nmap Scripting Engine vulnerabilities..." },
      { prg: 90, txt: "Evaluating OS kernel finger-printing signatures..." },
      { prg: 100, txt: "Finalizing topology network layers map..." }
    ];

    let currentStageIndex = 0;
    scanIntervalTimer = setInterval(async () => {
      if (currentStageIndex < stages.length) {
        const stage = stages[currentStageIndex];
        scanProgress = stage.prg;
        scanProgressText = stage.txt;
        addLog("info", `Sweep update: ${stage.txt}`);
        updateProgressBarUI();
        currentStageIndex++;
      } else {
        // Trigger server endpoint POST request
        clearInterval(scanIntervalTimer);
        await executeBackendScanAPI(range, profile, customFlags);
      }
    }, 800);
  }

  function updateProgressBarUI() {
    document.getElementById("scan-progress-text").textContent = scanProgressText;
    document.getElementById("scan-progress-percent").textContent = `${scanProgress}%`;
    document.getElementById("scan-progress-bar").style.width = `${scanProgress}%`;
  }

  function haltScanningProcess() {
    if (!isScanning) return;
    clearInterval(scanIntervalTimer);
    isScanning = false;
    scanProgress = 0;
    addLog("warning", "Scanning manual halt requested by operator.");
    
    document.getElementById("launch-scan-btn").disabled = false;
    document.getElementById("halt-scan-btn").classList.add("hidden");
    document.getElementById("scan-progress-wrapper").classList.add("hidden");
  }

  async function executeBackendScanAPI(targetRange, scanType, customOptions) {
    try {
      const res = await fetch("/api/scan", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          targetRange,
          scanType,
          customOptions: scanType === "Custom" ? customOptions : undefined,
          nseScripts: selectedNseScripts
        })
      });

      if (!res.ok) throw new Error("Server sweep failed.");

      const data = await res.json();
      const nodesFound = data.nodes || [];

      // Calculate totals
      const totalHosts = nodesFound.length;
      const onlineHosts = nodesFound.filter(n => n.status === "online").length;
      const offlineHosts = totalHosts - onlineHosts;
      const openPortsCount = nodesFound.reduce((acc, n) => acc + n.openPorts.length, 0);
      const vulnCount = nodesFound.reduce((acc, n) => acc + n.vulnerabilities.length, 0);
      const highRiskCount = nodesFound.filter(n => n.riskLevel === "High").length;
      const avgLatency = Math.round((nodesFound.reduce((acc, n) => acc + n.latency, 0) / (totalHosts || 1)) * 10) / 10;

      const newScan = {
        id: `scan_${Date.now()}`,
        timestamp: new Date().toISOString(),
        targetRange,
        scanType,
        status: "Completed",
        optionsUsed: scanType === "Custom" ? customOptions : `-T4 -sV --script=${selectedNseScripts.join(",")}`,
        nseScriptsRun: selectedNseScripts,
        nodes: nodesFound,
        summary: {
          totalHosts,
          onlineHosts,
          offlineHosts,
          openPortsCount,
          vulnCount,
          highRiskCount,
          avgLatency
        }
      };

      scans.unshift(newScan);
      activeScanId = newScan.id;
      
      addLog("info", `Completed. Discovered ${totalHosts} hosts with ${vulnCount} vulnerabilities.`);

      // Rogue banner alerts triggers
      const rogue = nodesFound.find(n => n.riskLevel === "High" && n.deviceType !== "Server");
      if (rogue) {
        rogueDeviceDetail = rogue;
        showRogueAlert = true;
        
        const banner = document.getElementById("rogue-banner");
        document.getElementById("rogue-banner-ip").textContent = rogue.ip;
        banner.classList.remove("hidden");
        addLog("warning", `SECURITY WARNING: Threat detected on host ${rogue.ip}.`);

        if (emailAlertAddress) {
          addLog("info", `Automated security dispatch sent to: ${emailAlertAddress}`);
          monitoredAlerts.unshift(`Threat node ${rogue.ip} dispatched to ${emailAlertAddress}`);
          renderAlertLogs();
        }
      }

      // Sync views
      updateScansHistoryList();
      syncActiveScanData();

      // Trigger automatic AI Assessment Threat analysis
      fetchAiSecurityAnalysis();

    } catch (err) {
      console.error(err);
      addLog("error", "Failed to interface with Express network scan APIs.");
      alert("Scan failed. Ensure backend integration services are operational.");
    } finally {
      isScanning = false;
      document.getElementById("launch-scan-btn").disabled = false;
      document.getElementById("halt-scan-btn").classList.add("hidden");
      document.getElementById("scan-progress-wrapper").classList.add("hidden");
    }
  }

  function renderAlertLogs() {
    const box = document.getElementById("alert-logs-box");
    if (!box) return;
    if (monitoredAlerts.length === 0) {
      box.innerHTML = `<span class="text-slate-500">No active alerts dispatched. Monitor running...</span>`;
      return;
    }
    box.innerHTML = monitoredAlerts.map(alt => `
      <span class="text-rose-650 dark:text-rose-400 flex items-center gap-1.5 font-semibold">
        <i data-lucide="alert-triangle" class="w-3 h-3"></i> ${alt}
      </span>
    `).join("");
    lucide.createIcons();
  }

  // --- REPORT EXPORTS (PDF, CSV, JSON, XML) ---
  function showExportMessage(format) {
    const bar = document.getElementById("export-loading-indicator");
    const text = document.getElementById("export-loading-text");
    text.textContent = `Generating export stream formatting (${format.toUpperCase()})...`;
    bar.classList.remove("hidden");
    setTimeout(() => {
      bar.classList.add("hidden");
    }, 1500);
  }

  function exportJSONReport() {
    const activeScan = getActiveScan();
    if (!activeScan) return;
    showExportMessage("json");

    const report = {
      reportType: "Network Topology & Security Mapping Audit",
      target: activeScan.targetRange,
      scanMethod: activeScan.scanType,
      scanOptions: activeScan.optionsUsed,
      timestamp: activeScan.timestamp,
      totalDevicesFound: activeScan.nodes.length,
      devices: activeScan.nodes
    };

    const str = `data:text/json;charset=utf-8,${encodeURIComponent(JSON.stringify(report, null, 2))}`;
    triggerDownload(str, `Network_Topology_Audit_${activeScan.targetRange.replace(/\//g, "_")}.json`);
    addLog("info", "JSON structured file compile finished.");
  }

  function exportCSVReport() {
    const activeScan = getActiveScan();
    if (!activeScan) return;
    showExportMessage("csv");

    let csv = "IP Address,Hostname,MAC Address,Vendor,Operating System,Device Type,Status,Latency (ms),Risk Level,Risk Score,Open Ports Count,Vulnerabilities Count\n";
    activeScan.nodes.forEach(n => {
      csv += [
        n.ip,
        n.hostname || "Unknown",
        n.mac,
        `"${n.vendor || 'Unknown'}"`,
        `"${n.os || 'Unknown'}"`,
        n.deviceType,
        n.status,
        n.latency,
        n.riskLevel,
        n.riskScore,
        n.openPorts.length,
        n.vulnerabilities.length
      ].join(",") + "\n";
    });

    const str = `data:text/csv;charset=utf-8,${encodeURIComponent(csv)}`;
    triggerDownload(str, `Network_Assets_${activeScan.targetRange.replace(/\//g, "_")}.csv`);
    addLog("info", "CSV spreadsheet file compile finished.");
  }

  function exportXMLReport() {
    const activeScan = getActiveScan();
    if (!activeScan) return;
    showExportMessage("xml");

    let xml = '<?xml version="1.0" encoding="UTF-8"?>\n<nmaprun>\n';
    xml += `  <scaninfo type="${activeScan.scanType}" target="${activeScan.targetRange}" options="${activeScan.optionsUsed}" time="${activeScan.timestamp}"/>\n`;
    xml += "  <hosts>\n";
    
    activeScan.nodes.forEach(n => {
      xml += `    <host status="${n.status}">\n`;
      xml += `      <address addr="${n.ip}" addrtype="ipv4"/>\n`;
      xml += `      <address addr="${n.mac}" addrtype="mac" vendor="${n.vendor}"/>\n`;
      xml += `      <hostnames><hostname name="${n.hostname}"/></hostnames>\n`;
      xml += `      <os><osmatch name="${n.os}"/></os>\n`;
      xml += `      <latency value="${n.latency}ms"/>\n`;
      xml += `      <ports>\n`;
      n.openPorts.forEach(p => {
        xml += `        <port protocol="${p.protocol}" portid="${p.port}"><state state="open"/><service name="${p.service}" version="${p.version}"/></port>\n`;
      });
      xml += `      </ports>\n`;
      xml += `      <risk level="${n.riskLevel}" score="${n.riskScore}"/>\n`;
      xml += `    </host>\n`;
    });
    
    xml += "  </hosts>\n</nmaprun>";
    
    const blob = new Blob([xml], { type: "text/xml" });
    const url = URL.createObjectURL(blob);
    triggerDownload(url, `Nmap_NSE_Scan_${activeScan.targetRange.replace(/\//g, "_")}.xml`);
    addLog("info", "XML document compile finished.");
  }

  function exportPDFReport() {
    const activeScan = getActiveScan();
    if (!activeScan) return;
    showExportMessage("pdf");
    addLog("info", "Compiling PDF Executive summary analytics report...");

    try {
      // jsPDF is imported from CDN to window.jspdf.jsPDF
      const { jsPDF } = window.jspdf;
      const doc = new jsPDF();
      let y = 20;

      // Title bg
      doc.setFillColor(15, 15, 18);
      doc.rect(0, 0, 210, 40, "F");

      doc.setTextColor(255, 255, 255);
      doc.setFont("helvetica", "bold");
      doc.setFontSize(20);
      doc.text("EXECUTIVE SECURITY & TOPOLOGY AUDIT", 20, 25);
      
      doc.setTextColor(148, 163, 184);
      doc.setFontSize(9);
      doc.setFont("helvetica", "normal");
      doc.text(`Target Scope: ${activeScan.targetRange}   |   Generated: ${new Date(activeScan.timestamp).toLocaleString()}`, 20, 32);

      y = 55;

      // Scan parameters box
      doc.setFillColor(248, 250, 252);
      doc.rect(20, y, 170, 32, "F");
      doc.setDrawColor(226, 232, 240);
      doc.rect(20, y, 170, 32);

      doc.setTextColor(15, 23, 42);
      doc.setFont("helvetica", "bold");
      doc.setFontSize(11);
      doc.text("SCAN EXECUTION SUMMARY", 25, y + 8);

      doc.setFont("helvetica", "normal");
      doc.setFontSize(9);
      doc.text(`Scan Mode: ${activeScan.scanType} Scan`, 25, y + 16);
      doc.text(`Nmap NSE Directives: ${activeScan.optionsUsed}`, 25, y + 24);
      doc.text(`Total Discovered Devices: ${activeScan.nodes.length} Live Hosts`, 110, y + 16);
      doc.text(`Critical Vulnerability Alerts: ${activeScan.nodes.reduce((acc, n) => acc + n.vulnerabilities.length, 0)} Warnings`, 110, y + 24);

      y += 45;

      // Table Discovered Network Nodes
      doc.setFont("helvetica", "bold");
      doc.setFontSize(13);
      doc.text("DISCOVERED NETWORK INVENTORY", 20, y);
      y += 8;

      doc.setFillColor(226, 232, 240);
      doc.rect(20, y, 170, 8, "F");
      doc.setFont("helvetica", "bold");
      doc.setFontSize(9);
      doc.setTextColor(15, 23, 42);
      doc.text("IP Address", 22, y + 6);
      doc.text("Hostname", 52, y + 6);
      doc.text("Vendor", 92, y + 6);
      doc.text("Device Type", 132, y + 6);
      doc.text("Risk Score", 168, y + 6);

      y += 8;
      doc.setFont("helvetica", "normal");
      doc.setTextColor(51, 65, 85);

      activeScan.nodes.forEach(n => {
        if (y > 270) {
          doc.addPage();
          y = 20;
        }
        
        doc.text(n.ip, 22, y + 6);
        doc.text(n.hostname || "Unknown", 52, y + 6);
        doc.text(n.vendor || "Generic", 92, y + 6);
        doc.text(n.deviceType, 132, y + 6);
        doc.text(`${n.riskScore}/100`, 168, y + 6);

        doc.setDrawColor(241, 245, 249);
        doc.line(20, y + 8, 190, y + 8);
        y += 8;
      });

      y += 15;

      // Vulnerabilities Section
      doc.setFont("helvetica", "bold");
      doc.setFontSize(13);
      doc.setTextColor(15, 23, 42);
      doc.text("SECURITY COMPLIANCE AUDIT", 20, y);
      y += 8;

      const vulnHosts = activeScan.nodes.filter(n => n.vulnerabilities.length > 0);
      if (vulnHosts.length === 0) {
        doc.setFont("helvetica", "normal");
        doc.setFontSize(10);
        doc.setTextColor(22, 163, 74);
        doc.text("No vulnerable services or legacy credentials detected on scanned network nodes.", 20, y + 6);
      } else {
        vulnHosts.forEach(n => {
          n.vulnerabilities.forEach(v => {
            if (y > 250) {
              doc.addPage();
              y = 20;
            }

            doc.setFillColor(254, 242, 242);
            doc.rect(20, y, 170, 24, "F");
            doc.setDrawColor(254, 226, 226);
            doc.rect(20, y, 170, 24);

            doc.setTextColor(153, 27, 27);
            doc.setFont("helvetica", "bold");
            doc.setFontSize(10);
            doc.text(`[${v.severity}] ${v.id}: ${v.title} (${n.ip})`, 24, y + 6);

            doc.setTextColor(51, 65, 85);
            doc.setFont("helvetica", "normal");
            doc.setFontSize(8.5);
            
            const solLines = doc.splitTextToSize(`Recommendation: ${v.solution || "Upgrade package versions."}`, 162);
            doc.text(`Description: ${v.description}`, 24, y + 12);
            doc.text(solLines, 24, y + 18);

            y += 28;
          });
        });
      }

      // Download file stream
      doc.save(`Network_Topology_Audit_Report_${activeScan.targetRange.replace(/\//g, "_")}.pdf`);
      addLog("info", "PDF Document file compile finished.");

    } catch (err) {
      console.error(err);
      addLog("error", "PDF file compilation failed.");
    }
  }

  function triggerDownload(href, filename) {
    const a = document.createElement("a");
    a.setAttribute("href", href);
    a.setAttribute("download", filename);
    document.body.appendChild(a);
    a.click();
    a.remove();
  }

})();
