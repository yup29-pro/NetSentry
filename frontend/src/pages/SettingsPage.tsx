import React, { useState, useEffect } from 'react';
import { 
  Sliders, 
  Wifi, 
  Check, 
  Database, 
  AlertCircle, 
  Info 
} from 'lucide-react';
import { api } from '../services/api';
import { NetworkInterface } from '../types';

interface SettingsProps {
  interfaces: NetworkInterface[];
  selectedInterface: string;
  onSelectInterface: (name: string) => void;
  onReloadInterfaces: () => void;
}

export const SettingsPage: React.FC<SettingsProps> = ({
  interfaces,
  selectedInterface,
  onSelectInterface,
  onReloadInterfaces,
}) => {
  const [healthStatus, setHealthStatus] = useState<any>(null);

  useEffect(() => {
    api.getHealth().then(setHealthStatus).catch(() => setHealthStatus({ status: 'offline' }));
  }, []);

  return (
    <div className="space-y-6 max-w-4xl mx-auto">
      
      {/* Network Interface Configuration */}
      <div className="bg-slate-900/60 border border-slate-800 rounded-lg p-5">
        <div className="flex items-center justify-between mb-3">
          <div className="flex items-center space-x-2">
            <Wifi className="w-5 h-5 text-cyan-400" />
            <h3 className="text-sm font-semibold text-slate-200">Network Interface Selection</h3>
          </div>
          <button
            onClick={onReloadInterfaces}
            className="text-xs font-mono text-cyan-400 hover:underline"
          >
            Refresh Adapters
          </button>
        </div>
        <p className="text-xs text-slate-400 font-mono mb-4">
          Select the active network adapter NetSentry will monitor for live packet inspection. On Windows, packet sniffing requires Npcap.
        </p>

        <div className="space-y-2">
          {interfaces.map((iface) => (
            <div
              key={iface.name}
              onClick={() => onSelectInterface(iface.name)}
              className={`p-3 rounded border cursor-pointer transition-all flex items-center justify-between text-xs font-mono ${
                selectedInterface === iface.name
                  ? 'bg-cyan-950/40 border-cyan-500/50 text-slate-100'
                  : 'bg-slate-950/40 border-slate-800 text-slate-400 hover:bg-slate-800/30'
              }`}
            >
              <div>
                <div className="flex items-center space-x-2">
                  <span className="font-bold text-slate-200">{iface.name}</span>
                  {iface.is_active && (
                    <span className="px-1.5 py-0.2 rounded text-[10px] bg-emerald-950 text-emerald-300 border border-emerald-800">
                      Active
                    </span>
                  )}
                </div>
                <p className="text-slate-400 text-[11px] mt-0.5">{iface.description}</p>
                <p className="text-slate-500 text-[10px] mt-0.5">IP: {iface.ip_address || 'Unassigned'} • MAC: {iface.mac_address || 'N/A'}</p>
              </div>

              {selectedInterface === iface.name && (
                <div className="flex items-center text-cyan-400 font-semibold text-xs">
                  <Check className="w-4 h-4 mr-1" /> Selected
                </div>
              )}
            </div>
          ))}
        </div>
      </div>

      {/* Detection Engine Parameters (Read-only view of thresholds) */}
      <div className="bg-slate-900/60 border border-slate-800 rounded-lg p-5">
        <div className="flex items-center space-x-2 mb-3">
          <Sliders className="w-5 h-5 text-indigo-400" />
          <h3 className="text-sm font-semibold text-slate-200">Detection Engine Thresholds</h3>
        </div>
        <p className="text-xs text-slate-400 font-mono mb-4">
          Rule-based heuristic thresholds configured for intrusion detection and alert generation.
        </p>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs font-mono">
          <div className="p-3 bg-slate-950/60 border border-slate-800 rounded">
            <span className="text-slate-400 block mb-1">Port Scan Window & Threshold</span>
            <span className="text-slate-200 font-semibold">15 unique ports / 10s sliding window</span>
          </div>
          <div className="p-3 bg-slate-950/60 border border-slate-800 rounded">
            <span className="text-slate-400 block mb-1">SYN Flood Burst Trigger</span>
            <span className="text-slate-200 font-semibold">50 TCP SYN packets / 5s window</span>
          </div>
          <div className="p-3 bg-slate-950/60 border border-slate-800 rounded">
            <span className="text-slate-400 block mb-1">Traffic Velocity Spike</span>
            <span className="text-slate-200 font-semibold">250 packets/sec aggregate</span>
          </div>
          <div className="p-3 bg-slate-950/60 border border-slate-800 rounded">
            <span className="text-slate-400 block mb-1">DNS Anomaly & Tunneling Length</span>
            <span className="text-slate-200 font-semibold">30 queries/5s or domain length &gt; 50 chars</span>
          </div>
        </div>
      </div>

      {/* System & Database Health */}
      <div className="bg-slate-900/60 border border-slate-800 rounded-lg p-5">
        <div className="flex items-center space-x-2 mb-3">
          <Database className="w-5 h-5 text-emerald-400" />
          <h3 className="text-sm font-semibold text-slate-200">System Telemetry & Health</h3>
        </div>

        <div className="flex items-center justify-between text-xs font-mono p-3 bg-slate-950/60 border border-slate-800 rounded">
          <div>
            <span className="text-slate-400">Backend API:</span>
            <span className="ml-2 font-semibold text-emerald-400">
              {healthStatus?.status === 'healthy' ? 'CONNECTED (FastAPI)' : 'DISCONNECTED'}
            </span>
          </div>
          <div className="text-slate-400">
            Version: <span className="text-slate-200">{healthStatus?.version || '1.0.0'}</span>
          </div>
        </div>
      </div>

    </div>
  );
};
