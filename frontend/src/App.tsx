import React, { useState, useEffect } from 'react';
import { Navbar } from './components/Navbar';
import { Overview } from './pages/Overview';
import { LiveMonitoring } from './pages/LiveMonitoring';
import { Threats } from './pages/Threats';
import { IPInvestigationPage } from './pages/IPInvestigation';
import { PCAPAnalysisPage } from './pages/PCAPAnalysis';
import { SettingsPage } from './pages/SettingsPage';
import { api } from './services/api';
import { useWebSocketMonitor } from './hooks/useWebSocket';
import { 
  SystemStats, 
  NetworkInterface, 
  NetworkPacket, 
  SecurityAlert, 
  ProtocolStat, 
  TrafficHistoryPoint 
} from './types';

export function App() {
  const [activeTab, setActiveTab] = useState('overview');
  const [isCapturing, setIsCapturing] = useState(false);
  const [selectedInterface, setSelectedInterface] = useState<string>('');
  const [interfaces, setInterfaces] = useState<NetworkInterface[]>([]);
  
  // Data states
  const [stats, setStats] = useState<SystemStats | null>(null);
  const [packets, setPackets] = useState<NetworkPacket[]>([]);
  const [alerts, setAlerts] = useState<SecurityAlert[]>([]);
  const [protocols, setProtocols] = useState<ProtocolStat[]>([]);
  const [trafficHistory, setTrafficHistory] = useState<TrafficHistoryPoint[]>([]);
  const [investigationIp, setInvestigationIp] = useState<string>('');
  const [isStreamPaused, setIsStreamPaused] = useState(false);

  // WebSocket hook for live reactive streaming
  const { isConnected, latestPacket, newAlerts, clearNewAlerts } = useWebSocketMonitor();

  // Load initial configuration and status
  const loadInitialData = async () => {
    try {
      const [ifaces, statusData, alertsData, statsData, protos, traffic] = await Promise.all([
        api.getInterfaces(),
        api.getCaptureStatus(),
        api.getAlerts({ limit: 50 }),
        api.getOverviewStats(),
        api.getProtocols(),
        api.getTrafficHistory(),
      ]);

      setInterfaces(ifaces);
      if (ifaces.length > 0 && !selectedInterface) {
        const activeOne = ifaces.find(i => i.is_active) || ifaces[0];
        setSelectedInterface(activeOne.name);
      }
      setIsCapturing(statusData.is_capturing);
      setAlerts(alertsData);
      setStats(statsData);
      setProtocols(protos);
      setTrafficHistory(traffic);
    } catch (err) {
      console.error('Failed to load initial NIDS data', err);
    }
  };

  useEffect(() => {
    loadInitialData();
    const interval = setInterval(async () => {
      try {
        const [statsData, protos, traffic, recentAlerts] = await Promise.all([
          api.getOverviewStats(),
          api.getProtocols(),
          api.getTrafficHistory(),
          api.getAlerts({ limit: 50 })
        ]);
        setStats(statsData);
        setProtocols(protos);
        setTrafficHistory(traffic);
        setAlerts(recentAlerts);
        setIsCapturing(statsData.capture_status === 'RUNNING');
      } catch (err) {
        // quiet poll
      }
    }, 4000);

    return () => clearInterval(interval);
  }, []);

  // Update on new packets from WebSocket stream
  useEffect(() => {
    if (latestPacket && !isStreamPaused) {
      setPackets(prev => [latestPacket, ...prev].slice(0, 500));
    }
  }, [latestPacket, isStreamPaused]);

  // Merge incoming alerts
  useEffect(() => {
    if (newAlerts.length > 0) {
      setAlerts(prev => {
        const existingIds = new Set(prev.map(a => a.id));
        const filteredNew = newAlerts.filter(a => !existingIds.has(a.id));
        return [...filteredNew, ...prev].slice(0, 100);
      });
      clearNewAlerts();
    }
  }, [newAlerts]);

  const handleToggleCapture = async () => {
    try {
      if (isCapturing) {
        await api.stopCapture();
        setIsCapturing(false);
      } else {
        await api.startCapture(selectedInterface || undefined);
        setIsCapturing(true);
      }
      const newStats = await api.getOverviewStats();
      setStats(newStats);
    } catch (err) {
      console.error('Error toggling capture', err);
    }
  };

  const handleUpdateAlertStatus = async (alertId: number, status: string) => {
    try {
      await api.updateAlertStatus(alertId, status);
      setAlerts(prev => prev.map(a => a.id === alertId ? { ...a, status: status as any } : a));
    } catch (err) {
      console.error('Failed to update alert status', err);
    }
  };

  const handleSelectIpForInvestigation = (ip: string) => {
    setInvestigationIp(ip);
    setActiveTab('investigation');
  };

  const unreadAlertsCount = alerts.filter(a => a.status === 'NEW').length;

  return (
    <div className="min-h-screen bg-[#0b0f19] text-slate-100 flex flex-col font-sans">
      
      {/* Top Navigation */}
      <Navbar
        activeTab={activeTab}
        setActiveTab={setActiveTab}
        isCapturing={isCapturing}
        onToggleCapture={handleToggleCapture}
        unreadAlertsCount={unreadAlertsCount}
      />

      {/* Main Content Area */}
      <main className="flex-1 max-w-7xl w-full mx-auto p-6">
        {activeTab === 'overview' && (
          <Overview
            stats={stats}
            protocols={protocols}
            trafficHistory={trafficHistory}
            recentAlerts={alerts}
            onInspectAlert={(alert) => {
              handleSelectIpForInvestigation(alert.source_ip);
            }}
            onNavigateToTab={setActiveTab}
          />
        )}

        {activeTab === 'live' && (
          <LiveMonitoring
            packets={packets}
            isPaused={isStreamPaused}
            onTogglePause={() => setIsStreamPaused(!isStreamPaused)}
            onSelectIpForInvestigation={handleSelectIpForInvestigation}
          />
        )}

        {activeTab === 'threats' && (
          <Threats
            alerts={alerts}
            onUpdateAlertStatus={handleUpdateAlertStatus}
            onSelectIpForInvestigation={handleSelectIpForInvestigation}
          />
        )}

        {activeTab === 'investigation' && (
          <IPInvestigationPage initialIp={investigationIp} />
        )}

        {activeTab === 'pcap' && (
          <PCAPAnalysisPage />
        )}

        {activeTab === 'settings' && (
          <SettingsPage
            interfaces={interfaces}
            selectedInterface={selectedInterface}
            onSelectInterface={setSelectedInterface}
            onReloadInterfaces={async () => {
              const ifaces = await api.getInterfaces();
              setInterfaces(ifaces);
            }}
          />
        )}
      </main>

      {/* Footer / SOC Telemetry Strip */}
      <footer className="bg-slate-950/80 border-t border-slate-900 px-6 py-2.5 text-xs font-mono text-slate-500">
        <div className="max-w-7xl mx-auto flex items-center justify-between">
          <div className="flex items-center space-x-4">
            <span>NETSENTRY NIDS CORE</span>
            <span>•</span>
            <span className="flex items-center space-x-1">
              <span className={`w-2 h-2 rounded-full ${isConnected ? 'bg-emerald-400' : 'bg-rose-500'}`} />
              <span className="text-slate-400">{isConnected ? 'WS LINK ACTIVE' : 'WS RECONNECTING'}</span>
            </span>
          </div>
          <div className="text-[11px] text-slate-500">
            Rule Engines: PortScan | SuspiciousIP | SYNFlood | TrafficAnomaly | DNSTunnel
          </div>
        </div>
      </footer>

    </div>
  );
}

export default App;
