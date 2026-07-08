import { ScanResult } from './types';

export const INITIAL_SCANS: ScanResult[] = [
  {
    id: "scan_1",
    timestamp: "2026-07-06T08:00:00-07:00",
    targetRange: "192.168.1.1/24",
    scanType: "Fast",
    status: "Completed",
    optionsUsed: "-F -sV --script=default",
    nseScriptsRun: ["dns-brute", "http-title", "ssl-cert"],
    nodes: [
      {
        id: "node_1",
        ip: "192.168.1.1",
        mac: "00:50:56:C0:00:01",
        vendor: "Cisco Systems",
        hostname: "gateway.local",
        os: "Cisco IOS",
        deviceType: "Router",
        status: "online",
        latency: 1.2,
        subnet: "192.168.1.0/24",
        lastScanned: "2026-07-06T08:00:15-07:00",
        riskLevel: "Low",
        riskScore: 15,
        openPorts: [
          { port: 80, protocol: "TCP", service: "http", version: "Apache httpd 2.4.41", banner: "Apache/2.4.41 (Unix)", nseResults: [{ scriptId: "http-title", output: "Site Title: Cisco Router Portal" }] },
          { port: 443, protocol: "TCP", service: "https", version: "OpenSSL 1.1.1d", banner: "nginx", nseResults: [{ scriptId: "ssl-cert", output: "Subject: commonName=gateway.local" }] }
        ],
        vulnerabilities: [],
        securityRecommendations: ["Ensure administrative HTTPS portal is restricted to local management IPs only.", "Disable unused diagnostic or legacy management services."]
      },
      {
        id: "node_2",
        ip: "192.168.1.10",
        mac: "3C:D9:2B:6F:82:11",
        vendor: "Dell Inc.",
        hostname: "db-server-01.local",
        os: "Ubuntu Linux 22.04",
        deviceType: "Server",
        status: "online",
        latency: 4.5,
        subnet: "192.168.1.0/24",
        lastScanned: "2026-07-06T08:01:10-07:00",
        riskLevel: "Medium",
        riskScore: 45,
        openPorts: [
          { port: 22, protocol: "TCP", service: "ssh", version: "OpenSSH 8.9p1 Ubuntu 3ubuntu0.1", banner: "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.1", nseResults: [{ scriptId: "ssh-hostkey", output: "2048 RSA (SHA256)" }] },
          { port: 5432, protocol: "TCP", service: "postgresql", version: "PostgreSQL JDBC Driver 14.1", banner: "PostgreSQL" }
        ],
        vulnerabilities: [
          { id: "CVE-2023-38408", title: "OpenSSH Agent Forwarding Vulnerability", description: "Remote code execution hazard via ssh-agent forwarding connection handling.", severity: "Medium", port: 22, service: "ssh", solution: "Disable agent forwarding or upgrade OpenSSH to 9.3p2 or newer." }
        ],
        securityRecommendations: ["Upgrade OpenSSH package to mitigate CVE-2023-38408.", "Enforce key-based authentication only, disabling SSH password-based login.", "Verify database access control list limits connections strictly to active backend app IPs."]
      },
      {
        id: "node_3",
        ip: "192.168.1.15",
        mac: "FC:FC:48:9A:BC:D1",
        vendor: "Apple Inc.",
        hostname: "admin-macbook.local",
        os: "macOS Sonoma",
        deviceType: "PC",
        status: "online",
        latency: 8.9,
        subnet: "192.168.1.0/24",
        lastScanned: "2026-07-06T08:01:45-07:00",
        riskLevel: "Low",
        riskScore: 10,
        openPorts: [
          { port: 22, protocol: "TCP", service: "ssh", version: "OpenSSH 9.0", banner: "SSH-2.0-OpenSSH_9.0" }
        ],
        vulnerabilities: [],
        securityRecommendations: ["Keep OS patches up-to-date.", "Enable local firewall on macOS to block unauthorized inbound traffic."]
      },
      {
        id: "node_4",
        ip: "192.168.1.100",
        mac: "00:11:32:4A:BC:3E",
        vendor: "Synology Inc.",
        hostname: "backup-nas.local",
        os: "Synology DSM (Linux)",
        deviceType: "Server",
        status: "online",
        latency: 2.1,
        subnet: "192.168.1.0/24",
        lastScanned: "2026-07-06T08:02:15-07:00",
        riskLevel: "High",
        riskScore: 78,
        openPorts: [
          { port: 21, protocol: "TCP", service: "ftp", version: "vsftpd 3.0.3", banner: "220 vsFTPd 3.0.3", nseResults: [{ scriptId: "ftp-anon", output: "Anonymous FTP login allowed" }] },
          { port: 445, protocol: "TCP", service: "microsoft-ds", version: "Samba 4.15", banner: "Samba", nseResults: [{ scriptId: "smb-vuln", output: "Potential SMB weakness detected" }] }
        ],
        vulnerabilities: [
          { id: "CVE-2021-44228", title: "Anonymous FTP Access Active", description: "FTP server permits anonymous login, allowing public read/write depending on ACLs.", severity: "High", port: 21, service: "ftp", solution: "Disable anonymous login in /etc/vsftpd.conf by setting 'anonymous_enable=NO'." },
          { id: "CVE-2020-0796", title: "SMBv3 Compression Vulnerability (SMBGhost)", description: "Remote code execution flaw in Microsoft Server Message Block 3.1.1 implementation.", severity: "High", port: 445, service: "microsoft-ds", solution: "Ensure SMBv3 compression is disabled or SMBv1/v2 are deactivated in favor of securely configured SMBv3." }
        ],
        securityRecommendations: ["IMMEDIATELY disable anonymous FTP authentication to prevent file leaks.", "Restrict SMB port 445 access to reliable backup triggers only, utilizing firewall rules.", "Set up automatic snapshots on the Synology NAS to defend against potential ransomware targeting SMB shares."]
      },
      {
        id: "node_5",
        ip: "192.168.1.150",
        mac: "00:17:88:51:B2:AA",
        vendor: "Philips Lighting",
        hostname: "hue-bridge.local",
        os: "Embedded Linux",
        deviceType: "IoT",
        status: "online",
        latency: 12.3,
        subnet: "192.168.1.0/24",
        lastScanned: "2026-07-06T08:02:40-07:00",
        riskLevel: "Low",
        riskScore: 20,
        openPorts: [
          { port: 80, protocol: "TCP", service: "http", version: "nginx" }
        ],
        vulnerabilities: [],
        securityRecommendations: ["Isolate IoT items like Hue Bridge on a dedicated VLAN separate from production servers."]
      },
      {
        id: "node_6",
        ip: "192.168.1.200",
        mac: "00:1B:A9:12:34:56",
        vendor: "Brother Industries",
        hostname: "office-printer.local",
        os: "Brother Firmware",
        deviceType: "Printer",
        status: "online",
        latency: 15.4,
        subnet: "192.168.1.0/24",
        lastScanned: "2026-07-06T08:02:55-07:00",
        riskLevel: "Medium",
        riskScore: 35,
        openPorts: [
          { port: 80, protocol: "TCP", service: "http", version: "Brother HTTP Server" },
          { port: 9100, protocol: "TCP", service: "jetdirect", version: "Brother JetDirect" },
          { port: 23, protocol: "TCP", service: "telnet", version: "Brother Telnet Daemon", banner: "Brother Telnet Service Active" }
        ],
        vulnerabilities: [
          { id: "SEC-TELNET-ACTIVE", title: "Insecure Protocol Detected: Telnet Active", description: "Telnet sends usernames and passwords in clear text over the local network.", severity: "Medium", port: 23, service: "telnet", solution: "Disable Telnet on the printer and utilize HTTPS / SSH where possible." }
        ],
        securityRecommendations: ["Disable the legacy clear-text Telnet protocol on port 23 in the printer's dashboard.", "Set a strong administrator password on the printer web interface to prevent configuration changes."]
      }
    ],
    summary: {
      totalHosts: 6,
      onlineHosts: 6,
      offlineHosts: 0,
      openPortsCount: 10,
      vulnCount: 4,
      highRiskCount: 1,
      avgLatency: 7.4
    }
  },
  {
    id: "scan_2",
    timestamp: "2026-07-05T14:30:00-07:00",
    targetRange: "192.168.1.1/24",
    scanType: "Fast",
    status: "Completed",
    optionsUsed: "-F -sV",
    nseScriptsRun: ["http-title"],
    nodes: [
      {
        id: "node_1",
        ip: "192.168.1.1",
        mac: "00:50:56:C0:00:01",
        vendor: "Cisco Systems",
        hostname: "gateway.local",
        os: "Cisco IOS",
        deviceType: "Router",
        status: "online",
        latency: 1.1,
        subnet: "192.168.1.0/24",
        lastScanned: "2026-07-05T14:30:10-07:00",
        riskLevel: "Low",
        riskScore: 15,
        openPorts: [
          { port: 80, protocol: "TCP", service: "http", version: "Apache httpd 2.4.41" }
        ],
        vulnerabilities: [],
        securityRecommendations: ["Restructure default access limits."]
      },
      {
        id: "node_2",
        ip: "192.168.1.10",
        mac: "3C:D9:2B:6F:82:11",
        vendor: "Dell Inc.",
        hostname: "db-server-01.local",
        os: "Ubuntu Linux 22.04",
        deviceType: "Server",
        status: "online",
        latency: 4.2,
        subnet: "192.168.1.0/24",
        lastScanned: "2026-07-05T14:30:50-07:00",
        riskLevel: "Medium",
        riskScore: 40,
        openPorts: [
          { port: 22, protocol: "TCP", service: "ssh", version: "OpenSSH 8.9p1" },
          { port: 5432, protocol: "TCP", service: "postgresql", version: "PostgreSQL JDBC" }
        ],
        vulnerabilities: [],
        securityRecommendations: ["Review authentication log patterns regularly."]
      },
      {
        id: "node_4",
        ip: "192.168.1.100",
        mac: "00:11:32:4A:BC:3E",
        vendor: "Synology Inc.",
        hostname: "backup-nas.local",
        os: "Synology DSM (Linux)",
        deviceType: "Server",
        status: "online",
        latency: 2.3,
        subnet: "192.168.1.0/24",
        lastScanned: "2026-07-05T14:31:20-07:00",
        riskLevel: "High",
        riskScore: 78,
        openPorts: [
          { port: 21, protocol: "TCP", service: "ftp", version: "vsftpd 3.0.3" },
          { port: 445, protocol: "TCP", service: "microsoft-ds", version: "Samba 4.15" }
        ],
        vulnerabilities: [
          { id: "CVE-2021-44228", title: "Anonymous FTP Access Active", description: "FTP server permits anonymous login.", severity: "High", port: 21, service: "ftp", solution: "Disable anonymous login." }
        ],
        securityRecommendations: ["Enforce user ACL policies."]
      }
    ],
    summary: {
      totalHosts: 3,
      onlineHosts: 3,
      offlineHosts: 0,
      openPortsCount: 5,
      vulnCount: 1,
      highRiskCount: 1,
      avgLatency: 2.5
    }
  }
];

export const VULNERABILITY_CATALOG = [
  {
    pattern: /ftp/i,
    vuln: {
      id: "VULN-FTP-ANON",
      title: "Anonymous FTP Service Enabled",
      description: "Allows unauthenticated users to read or write files to the FTP repository.",
      severity: "High" as const,
      solution: "Configure 'anonymous_enable=NO' in the FTP server config."
    }
  },
  {
    pattern: /ssh/i,
    vuln: {
      id: "CVE-2023-38408",
      title: "OpenSSH Agent Forwarding Vulnerability",
      description: "Weakness in OpenSSH agent forwarding allows remote command execution by an attacker.",
      severity: "Medium" as const,
      solution: "Apply the latest OpenSSH updates and disable agent forwarding."
    }
  },
  {
    pattern: /telnet/i,
    vuln: {
      id: "VULN-TELNET-CLEAR",
      title: "Insecure Telnet Protocol Enabled",
      description: "Telnet protocol transmits all session credentials and inputs in clear text, leaving it vulnerable to eavesdropping.",
      severity: "Medium" as const,
      solution: "Deactivate Telnet daemon and adopt secure cryptographic alternatives such as SSH."
    }
  },
  {
    pattern: /smb/i,
    vuln: {
      id: "CVE-2020-0796",
      title: "SMBGhost Compression Flaw",
      description: "High risk vulnerability in Microsoft SMBv3 compression layer potentially leading to arbitrary code execution.",
      severity: "High" as const,
      solution: "Apply patch or disable SMBv3 compression."
    }
  },
  {
    pattern: /apache\/2\.[0-3]/i,
    vuln: {
      id: "CVE-2019-0211",
      title: "Apache HTTP Server Privilege Escalation",
      description: "A local attacker can escalate privileges to root via graceful restarts.",
      severity: "High" as const,
      solution: "Upgrade Apache HTTP Server to version 2.4.39 or later."
    }
  },
  {
    pattern: /ssl/i,
    vuln: {
      id: "VULN-SSL-MD5",
      title: "Weak Cryptographic Signature Algorithm",
      description: "The SSL/TLS certificate utilizes an obsolete signature algorithm (MD5/SHA1).",
      severity: "Low" as const,
      solution: "Regenerate the SSL/TLS certificate with a SHA-256 signature algorithm."
    }
  }
];
