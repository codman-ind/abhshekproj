import express from "express";
import path from "path";
import { GoogleGenAI, Type } from "@google/genai";
import dotenv from "dotenv";
import { INITIAL_SCANS } from "./data";

dotenv.config();

const app = express();
const PORT = 3000;

app.use(express.json());
app.set("view engine", "ejs");
app.set("views", path.join(process.cwd(), "views"));
app.use(express.static(path.join(process.cwd(), "public")));

// Serve dashboard view
app.get("/", (req, res) => {
  res.render("index", {
    initialScans: JSON.stringify(INITIAL_SCANS),
    geminiConfigured: !!process.env.GEMINI_API_KEY
  });
});

// Initialize Gemini SDK with telemetry header
const ai = process.env.GEMINI_API_KEY ? new GoogleGenAI({
  apiKey: process.env.GEMINI_API_KEY,
  httpOptions: {
    headers: {
      'User-Agent': 'aistudio-build'
    }
  }
}) : null;

// API routes first
app.get("/api/health", (req, res) => {
  res.json({ status: "ok", geminiConfigured: !!process.env.GEMINI_API_KEY });
});

/**
 * Route: POST /api/scan
 * Simulates a highly detailed Nmap network scan using target IP or range,
 * and if Gemini is configured, enhances the response by generating realistic vulnerabilities,
 * service versions, Nmap Scripting Engine (NSE) outputs, and detailed security recommendations
 * based on the scan options selected.
 */
app.post("/api/scan", async (req, res) => {
  const { targetRange, scanType, customOptions, nseScripts } = req.body;
  
  if (!targetRange) {
    return res.status(400).json({ error: "Target IP address or range is required." });
  }

  // Create a base set of nodes matching the subnet input.
  // We'll generate realistic nodes based on the input prefix, or fall back to 192.168.1.x
  let baseIpPrefix = "192.168.1";
  const ipv4Regex = /(\d{1,3})\.(\d{1,3})\.(\d{1,3})/;
  const match = targetRange.match(ipv4Regex);
  if (match) {
    baseIpPrefix = `${match[1]}.${match[2]}.${match[3]}`;
  }

  // Define some candidate device types, vendors, hosts to make the simulation rich and realistic
  const candidates = [
    {
      ipOffset: 1,
      hostname: "gateway.local",
      vendor: "Cisco Systems",
      deviceType: "Router",
      os: "Cisco IOS 15.6",
      openPorts: [
        { port: 80, protocol: "TCP", service: "http", version: "Apache httpd 2.4.54", banner: "Apache/2.4.54 (Unix)" },
        { port: 443, protocol: "TCP", service: "https", version: "Apache httpd 2.4.54", banner: "Apache/2.4.54 (Unix) OpenSSL/1.1.1q" },
        { port: 22, protocol: "TCP", service: "ssh", version: "Cisco SSH v2.0", banner: "SSH-2.0-Cisco-1.25" }
      ],
      mac: "00:E0:4C:53:11:00",
      latency: 0.8
    },
    {
      ipOffset: 10,
      hostname: "web-server.local",
      vendor: "Dell Inc.",
      deviceType: "Server",
      os: "Ubuntu Linux 22.04 LTS",
      openPorts: [
        { port: 80, protocol: "TCP", service: "http", version: "nginx 1.22.1", banner: "nginx/1.22.1" },
        { port: 443, protocol: "TCP", service: "https", version: "nginx 1.22.1", banner: "nginx/1.22.1" },
        { port: 22, protocol: "TCP", service: "ssh", version: "OpenSSH 8.9p1", banner: "SSH-2.0-OpenSSH_8.9p1" },
        { port: 8080, protocol: "TCP", service: "http-proxy", version: "Apache Tomcat 9.0.58", banner: "Apache Tomcat/9.0.58" }
      ],
      mac: "D4:AE:52:8A:2B:B3",
      latency: 2.4
    },
    {
      ipOffset: 25,
      hostname: "user-pc-01.local",
      vendor: "HP Inc.",
      deviceType: "PC",
      os: "Microsoft Windows 11 Enterprise",
      openPorts: [
        { port: 135, protocol: "TCP", service: "msrpc", version: "Microsoft Windows RPC" },
        { port: 445, protocol: "TCP", service: "microsoft-ds", version: "Windows 11 SMB Server", banner: "Windows 11 SMB" }
      ],
      mac: "70:54:F2:1C:2F:3A",
      latency: 4.5
    },
    {
      ipOffset: 45,
      hostname: "backup-storage.local",
      vendor: "Synology Inc.",
      deviceType: "Server",
      os: "Synology DiskStation Manager (DSM)",
      openPorts: [
        { port: 21, protocol: "TCP", service: "ftp", version: "vsftpd 3.0.3", banner: "220 vsFTPd 3.0.3 ready" },
        { port: 5000, protocol: "TCP", service: "http", version: "nginx" }
      ],
      mac: "00:11:32:B1:A2:9C",
      latency: 1.9
    },
    {
      ipOffset: 80,
      hostname: "office-printer.local",
      vendor: "HP Inc.",
      deviceType: "Printer",
      os: "Embedded HP JetDirect Firmware",
      openPorts: [
        { port: 80, protocol: "TCP", service: "http", version: "HP Web Jetadmin" },
        { port: 9100, protocol: "TCP", service: "jetdirect", version: "HP Print Spooler Service" },
        { port: 23, protocol: "TCP", service: "telnet", version: "HP Embedded Telnet Server", banner: "Welcome to HP JetDirect Telnet" }
      ],
      mac: "A0:1D:48:22:90:FC",
      latency: 8.2
    },
    {
      ipOffset: 120,
      hostname: "philips-hue.local",
      vendor: "Philips Lighting",
      deviceType: "IoT",
      os: "Embedded Linux 4.14",
      openPorts: [
        { port: 80, protocol: "TCP", service: "http", version: "nginx" }
      ],
      mac: "00:17:88:AB:CD:EF",
      latency: 15.1
    }
  ];

  // Adjust number of active devices depending on targetRange size or scanType (Fast vs. Full)
  let activeCount = 3;
  if (scanType === "Full") {
    activeCount = candidates.length;
  } else if (scanType === "Fast") {
    activeCount = 4;
  } else {
    // Custom scan
    activeCount = 5;
  }

  // Build the list of scanned devices
  const scannedNodes = candidates.slice(0, activeCount).map(c => {
    const ip = `${baseIpPrefix}.${c.ipOffset}`;
    return {
      id: `node_gen_${c.ipOffset}`,
      ip,
      mac: c.mac,
      vendor: c.vendor,
      hostname: c.hostname,
      os: c.os,
      deviceType: c.deviceType,
      status: "online" as const,
      latency: Math.round((c.latency + Math.random() * 2) * 10) / 10,
      openPorts: c.openPorts.map(p => ({
        port: p.port,
        protocol: p.protocol as 'TCP' | 'UDP',
        service: p.service,
        version: p.version,
        banner: p.banner || undefined,
        nseResults: []
      })),
      subnet: `${baseIpPrefix}.0/24`,
      lastScanned: new Date().toISOString(),
      riskLevel: "Low" as const,
      riskScore: 10,
      vulnerabilities: [],
      securityRecommendations: []
    };
  });

  // If Gemini is available, we request structured enhancements for the discovered nodes!
  // This turns the simulated network mapper into an amazing, interactive threat visualizer and NSE engine.
  if (ai) {
    try {
      const prompt = `
        You are simulating an advanced network scanner. I have scanned a subnet "${targetRange}" using Nmap type "${scanType}".
        Custom options: "${customOptions || 'None'}". NSE scripts running: ${JSON.stringify(nseScripts || [])}.

        The initial list of discovered hosts is:
        ${JSON.stringify(scannedNodes, null, 2)}

        For each discovered host, enhance it with:
        1. Appropriate Nmap Scripting Engine (NSE) script output findings on relevant open ports.
           Include script results for default NSE scripts like 'http-title', 'ssl-cert', 'ftp-anon', 'ssh-hostkey', 'smb-vuln', 'dns-brute', or vulnerability checkers.
        2. Detect vulnerabilities based on the service versions (e.g., vsftpd 3.0.3, Apache 2.4.54, obsolete versions) and trigger NSE scripts. Assign a proper CVE or custom security tag.
        3. Rate the 'riskLevel' ('Low', 'Medium', 'High') and a custom 'riskScore' (0-100).
        4. Populate realistic and professional security recommendations for that host based on open ports.
        5. Return the full enhanced hosts list as a JSON array keeping the original host IDs, IPs, mac, hostname, vendor, deviceType, os, status, latency and subnet fields intact.

        Return ONLY a JSON array of enhanced hosts matching the schema structure.
      `;

      const response = await ai.models.generateContent({
        model: "gemini-3.5-flash",
        contents: prompt,
        config: {
          responseMimeType: "application/json",
          responseSchema: {
            type: Type.ARRAY,
            items: {
              type: Type.OBJECT,
              properties: {
                id: { type: Type.STRING },
                ip: { type: Type.STRING },
                mac: { type: Type.STRING },
                vendor: { type: Type.STRING },
                hostname: { type: Type.STRING },
                os: { type: Type.STRING },
                deviceType: { type: Type.STRING },
                status: { type: Type.STRING },
                latency: { type: Type.NUMBER },
                subnet: { type: Type.STRING },
                lastScanned: { type: Type.STRING },
                riskLevel: { type: Type.STRING },
                riskScore: { type: Type.NUMBER },
                openPorts: {
                  type: Type.ARRAY,
                  items: {
                    type: Type.OBJECT,
                    properties: {
                      port: { type: Type.INTEGER },
                      protocol: { type: Type.STRING },
                      service: { type: Type.STRING },
                      version: { type: Type.STRING },
                      banner: { type: Type.STRING },
                      nseResults: {
                        type: Type.ARRAY,
                        items: {
                          type: Type.OBJECT,
                          properties: {
                            scriptId: { type: Type.STRING },
                            output: { type: Type.STRING },
                            severity: { type: Type.STRING }
                          },
                          required: ["scriptId", "output"]
                        }
                      }
                    },
                    required: ["port", "protocol", "service", "version"]
                  }
                },
                vulnerabilities: {
                  type: Type.ARRAY,
                  items: {
                    type: Type.OBJECT,
                    properties: {
                      id: { type: Type.STRING },
                      title: { type: Type.STRING },
                      description: { type: Type.STRING },
                      severity: { type: Type.STRING },
                      port: { type: Type.INTEGER },
                      service: { type: Type.STRING },
                      solution: { type: Type.STRING }
                    },
                    required: ["id", "title", "description", "severity"]
                  }
                },
                securityRecommendations: {
                  type: Type.ARRAY,
                  items: { type: Type.STRING }
                }
              },
              required: ["id", "ip", "mac", "vendor", "hostname", "os", "deviceType", "status", "latency", "subnet", "openPorts", "riskLevel", "riskScore", "vulnerabilities", "securityRecommendations"]
            }
          }
        }
      });

      const textResult = response.text?.trim() || "[]";
      const enhancedNodes = JSON.parse(textResult);
      if (Array.isArray(enhancedNodes) && enhancedNodes.length > 0) {
        return res.json({ nodes: enhancedNodes });
      }
    } catch (e) {
      console.error("Gemini enhancement failed or timeout:", e);
      // Fallback: Enhance nodes locally with some mock vulnerabilities and recommendations
    }
  }

  // Fallback / Basic Offline Enhancer
  const enhancedNodes = scannedNodes.map(node => {
    let riskLevel: 'Low' | 'Medium' | 'High' = 'Low';
    let riskScore = 12;
    const vulnerabilities = [];
    const recommendations = [];

    // Cisco Router Port 80/22
    if (node.deviceType === 'Router') {
      recommendations.push("Enforce TLS configuration and disable port 80 HTTP admin pages.");
      recommendations.push("Restructure firewall policies to accept SSH admin tunnels strictly on VPN networks.");
    }

    // Server Port 21/ftp/vsftpd or legacy services
    const hasFtp = node.openPorts.find(p => p.port === 21);
    if (hasFtp) {
      riskLevel = 'High';
      riskScore = 82;
      vulnerabilities.push({
        id: "CVE-2021-44228",
        title: "Anonymous FTP Service Permitted",
        description: "FTP service enables public login without password verification, exposing network structure files.",
        severity: "High" as const,
        port: 21,
        service: "ftp",
        solution: "Disable 'anonymous_enable=NO' in vsftpd configuration file."
      });
      recommendations.push("Deactivate anonymous file transfers and mandate secure protocols like SFTP.");
    }

    // Server Port 8080/tomcat
    const hasTomcat = node.openPorts.find(p => p.port === 8080);
    if (hasTomcat) {
      riskLevel = 'Medium';
      riskScore = 48;
      vulnerabilities.push({
        id: "CVE-2020-1938",
        title: "Apache Tomcat Ghostcat vulnerability",
        description: "Potential vulnerability in AJP connector on port 8009, enabling arbitrary file read.",
        severity: "Medium" as const,
        port: 8080,
        service: "http-proxy",
        solution: "Upgrade Tomcat to v9.0.31 or disable AJP Connector."
      });
      recommendations.push("Deactivate Apache Tomcat default managerial dashboard logins.");
    }

    // Printer Telnet
    const hasTelnet = node.openPorts.find(p => p.port === 23);
    if (hasTelnet) {
      riskLevel = 'Medium';
      riskScore = 55;
      vulnerabilities.push({
        id: "SEC-TELNET-ACTIVE",
        title: "Plaintext Telnet Console Enabled",
        description: "The system runs telnet administrative access, facilitating session credential hijacking via packet sniffing.",
        severity: "Medium" as const,
        port: 23,
        service: "telnet",
        solution: "Block port 23 and shift to SSH for encrypted sessions."
      });
      recommendations.push("Deactivate cleartext command consoles on all office equipment.");
    }

    // Default recommendation if empty
    if (recommendations.length === 0) {
      recommendations.push("Verify automatic update scheduling is enabled for active Operating Systems.");
    }

    return {
      ...node,
      riskLevel,
      riskScore,
      vulnerabilities,
      securityRecommendations: recommendations
    };
  });

  return res.json({ nodes: enhancedNodes });
});

/**
 * Route: POST /api/generate-recommendations
 * Uses Gemini AI to analyze the overall network scanning result topology and generate
 * executive vulnerability trends, actionable defense recommendations, and secure design patterns.
 */
app.post("/api/generate-recommendations", async (req, res) => {
  const { nodes } = req.body;
  if (!nodes || !Array.isArray(nodes)) {
    return res.status(400).json({ error: "No scan nodes provided for security analysis." });
  }

  if (!ai) {
    return res.json({
      summary: "This is a local security intelligence report summary because the Gemini API key is currently offline. Key concerns: anonymous storage configurations and active clear-text administrative consoles in local subnets.",
      recommendations: [
        "Construct a isolated virtual local area network (VLAN) for smart network items and peripherals.",
        "Secure remote shell access by enforcing certificate-based logins and replacing Telnet.",
        "Establish automated endpoint health auditing with automatic package patches."
      ]
    });
  }

  try {
    const prompt = `
      You are a Principal Cloud Security Architect. Perform a threat modeling assessment and network risk audit based on these scanned hosts:
      ${JSON.stringify(nodes, null, 2)}

      Please generate a comprehensive threat trend summary, and 5 priority network mitigation actions.
      Provide the result in valid JSON with "summary" (string, max 300 words) and "recommendations" (string array, containing 5 structured items).
    `;

    const response = await ai.models.generateContent({
      model: "gemini-3.5-flash",
      contents: prompt,
      config: {
        responseMimeType: "application/json",
        responseSchema: {
          type: Type.OBJECT,
          properties: {
            summary: { type: Type.STRING },
            recommendations: {
              type: Type.ARRAY,
              items: { type: Type.STRING }
            }
          },
          required: ["summary", "recommendations"]
        }
      }
    });

    const parsed = JSON.parse(response.text?.trim() || "{}");
    return res.json(parsed);
  } catch (err) {
    console.error("Gemini executive report generation failed:", err);
    return res.status(500).json({ error: "Failed to compile security recommendations." });
  }
});

// Start the Express server
async function startServer() {
  app.listen(PORT, "0.0.0.0", () => {
    console.log(`Server running on http://localhost:${PORT}`);
  });
}

startServer();
