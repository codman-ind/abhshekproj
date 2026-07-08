export interface NetworkNode {
  id: string;
  ip: string;
  mac: string;
  vendor: string;
  hostname: string;
  os: string;
  deviceType: 'PC' | 'Router' | 'Server' | 'Printer' | 'Switch' | 'IoT' | 'Mobile' | 'Unknown';
  status: 'online' | 'offline';
  latency: number; // ms
  openPorts: OpenPort[];
  subnet: string;
  lastScanned: string;
  riskLevel: 'Low' | 'Medium' | 'High';
  riskScore: number; // 0 - 100
  vulnerabilities: Vulnerability[];
  securityRecommendations: string[];
}

export interface OpenPort {
  port: number;
  protocol: 'TCP' | 'UDP';
  service: string;
  version: string;
  banner?: string;
  nseResults?: NseResult[];
}

export interface NseResult {
  scriptId: string;
  output: string;
  severity?: 'info' | 'low' | 'medium' | 'high';
}

export interface Vulnerability {
  id: string; // e.g., CVE-2023-xxxx or custom ID
  title: string;
  description: string;
  severity: 'Low' | 'Medium' | 'High';
  port?: number;
  service?: string;
  solution?: string;
}

export interface ScanResult {
  id: string;
  timestamp: string;
  targetRange: string;
  scanType: 'Fast' | 'Full' | 'Custom';
  status: 'Completed' | 'Failed' | 'In Progress';
  nodes: NetworkNode[];
  summary: {
    totalHosts: number;
    onlineHosts: number;
    offlineHosts: number;
    openPortsCount: number;
    vulnCount: number;
    highRiskCount: number;
    avgLatency: number;
  };
  optionsUsed: string;
  nseScriptsRun: string[];
}

export interface ScanLog {
  id: string;
  timestamp: string;
  level: 'info' | 'warning' | 'error';
  message: string;
}

export interface UserSession {
  username: string;
  role: 'Admin' | 'User';
}
