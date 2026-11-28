import React, { useState, useEffect } from 'react';
import { 
  Search, 
  ShieldAlert, 
  Layers, 
  Activity, 
  CheckCircle, 
  XCircle, 
  ExternalLink 
} from 'lucide-react';
import { api } from '../services/api';
import { IPInvestigation } from '../types';

interface IPInvestigationPageProps {
  initialIp?: string;
}

export const IPInvestigationPage: React.FC<IPInvestigationPageProps> = ({ initialIp = '' }) => {
  const [ipInput, setIpInput] = useState(initialIp);
  const [investigationData, setInvestigationData] = useState<IPInvestigation | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (initialIp) {
      setIpInput(initialIp);
      handleSearch(initialIp);
    }
  }, [initialIp]);

  const handleSearch = async (targetIp?: string) => {
    const ip = targetIp || ipInput;
    if (!ip.trim()) return;

    setLoading(true);
    setError(null);
    try {
      const data = await api.investigateIp(ip.trim());
      setInvestigationData(data);
    } catch (err: any) {
      setError(err?.response?.data?.detail || 'Failed to inspect IP');
      setInvestigationData(null);
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="space-y-5">
      
      {/* Search Input Bar */}
      <div className="bg-slate-900/60 border border-slate-800 rounded-lg p-4">
        <h3 className="text-sm font-semibold text-slate-200 mb-2">Host & IP Forensic Investigation</h3>
        <p className="text-xs text-slate-400 font-mono mb-4">
          Query network flows, traffic history, connection velocity, and threat alerts associated with any IP.
        </p>

        <form onSubmit={(e) => { e.preventDefault(); handleSearch(); }} className="flex items-center space-x-2">
          <div className="relative flex-1">
            <Search className="w-4 h-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              placeholder="Enter IP address (e.g., 192.168.1.105 or 198.51.100.4)..."
              value={ipInput}
              onChange={(e) => setIpInput(e.target.value)}
              className="w-full bg-slate-950/80 border border-slate-800 rounded pl-9 pr-3 py-2 text-xs font-mono text-slate-200 placeholder-slate-500 focus:outline-none focus:border-cyan-500/50"
            />
          </div>
          <button
            type="submit"
            disabled={loading}
            className="px-5 py-2 bg-cyan-600 hover:bg-cyan-500 text-white rounded text-xs font-mono font-semibold transition-colors disabled:opacity-50"
          >
            {loading ? 'Analyzing...' : 'Investigate Host'}
          </button>
        </form>

        {error && (
          <div className="mt-3 text-xs font-mono text-rose-400 bg-rose-950/40 border border-rose-800 p-2.5 rounded">
            {error}
          </div>
        )}
      </div>

      {/* Investigation Details */}
      {investigationData && (
        <div className="space-y-5">
          
          {/* Metadata Cards */}
          <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
            
            <div className="bg-slate-900/60 border border-slate-800 rounded-lg p-4 font-mono text-xs">
              <span className="text-slate-400 block mb-1">Target Address</span>
              <span className="text-base font-bold text-cyan-300">{investigationData.ip}</span>
              <div className="mt-2 flex items-center space-x-2">
                <span className={`px-2 py-0.5 rounded text-[10px] font-bold ${investigationData.is_private ? 'bg-blue-950 text-blue-300 border border-blue-800' : 'bg-slate-800 text-slate-300'}`}>
                  {investigationData.is_private ? 'PRIVATE RFC1918' : 'PUBLIC IP'}
                </span>
                {investigationData.is_blocklisted && (
                  <span className="px-2 py-0.5 rounded text-[10px] font-bold bg-rose-950 text-rose-300 border border-rose-800">
                    THREAT BLOCKLIST
                  </span>
                )}
              </div>
            </div>

            <div className="bg-slate-900/60 border border-slate-800 rounded-lg p-4 font-mono text-xs">
              <span className="text-slate-400 block mb-1">Total Packets / Transferred</span>
              <span className="text-base font-bold text-slate-100">{investigationData.total_connections.toLocaleString()} pkts</span>
              <p className="text-slate-400 mt-2">{(investigationData.total_bytes / 1024).toFixed(1)} KB Total</p>
            </div>

            <div className="bg-slate-900/60 border border-slate-800 rounded-lg p-4 font-mono text-xs">
              <span className="text-slate-400 block mb-1">Threat Alerts Triggered</span>
              <span className={`text-base font-bold ${investigationData.alerts_associated.length > 0 ? 'text-rose-400' : 'text-emerald-400'}`}>
                {investigationData.alerts_associated.length} Alerts
              </span>
              <p className="text-slate-400 mt-2">Severity: {investigationData.alerts_associated.length > 0 ? 'Elevated' : 'Clean'}</p>
            </div>

            <div className="bg-slate-900/60 border border-slate-800 rounded-lg p-4 font-mono text-xs">
              <span className="text-slate-400 block mb-1">First & Last Observed</span>
              <p className="text-slate-300 truncate">First: {investigationData.first_seen ? new Date(investigationData.first_seen).toLocaleTimeString() : 'N/A'}</p>
              <p className="text-slate-300 truncate mt-1">Last: {investigationData.last_seen ? new Date(investigationData.last_seen).toLocaleTimeString() : 'N/A'}</p>
            </div>

          </div>

          {/* Protocols and Flows */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
            
            {/* Protocol Usage */}
            <div className="bg-slate-900/60 border border-slate-800 rounded-lg p-4">
              <h4 className="text-xs font-semibold text-slate-200 mb-3">Protocol Distribution for {investigationData.ip}</h4>
              <div className="space-y-2">
                {Object.entries(investigationData.protocol_usage).length === 0 ? (
                  <p className="text-xs font-mono text-slate-500">No protocol telemetry recorded.</p>
                ) : (
                  Object.entries(investigationData.protocol_usage).map(([proto, count]) => (
                    <div key={proto} className="flex justify-between items-center text-xs font-mono bg-slate-950/60 p-2 rounded border border-slate-800">
                      <span className="font-semibold text-cyan-300">{proto}</span>
                      <span className="text-slate-300">{count} packets</span>
                    </div>
                  ))
                )}
              </div>
            </div>

            {/* Associated Alerts */}
            <div className="bg-slate-900/60 border border-slate-800 rounded-lg p-4">
              <h4 className="text-xs font-semibold text-slate-200 mb-3">Associated Security Detections</h4>
              <div className="space-y-2 max-h-56 overflow-y-auto">
                {investigationData.alerts_associated.length === 0 ? (
                  <p className="text-xs font-mono text-slate-500">No security alerts associated with this IP.</p>
                ) : (
                  investigationData.alerts_associated.map((alert) => (
                    <div key={alert.id} className="p-2.5 rounded bg-slate-950/60 border border-slate-800 text-xs font-mono space-y-1">
                      <div className="flex justify-between">
                        <span className="font-semibold text-rose-300">{alert.category}</span>
                        <span className="text-slate-500 text-[10px]">{new Date(alert.timestamp).toLocaleTimeString()}</span>
                      </div>
                      <p className="text-slate-400 text-[11px]">{alert.description}</p>
                    </div>
                  ))
                )}
              </div>
            </div>

          </div>

          {/* Recent Connections / Flows */}
          <div className="bg-slate-900/60 border border-slate-800 rounded-lg p-4">
            <h4 className="text-xs font-semibold text-slate-200 mb-3">Recent Network Flows</h4>
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs font-mono">
                <thead className="bg-slate-950/80 text-slate-400 border-b border-slate-800">
                  <tr>
                    <th className="py-2 px-3">Protocol</th>
                    <th className="py-2 px-3">Source</th>
                    <th className="py-2 px-3">Destination</th>
                    <th className="py-2 px-3">Port</th>
                    <th className="py-2 px-3">Packets</th>
                    <th className="py-2 px-3 text-right">Bytes</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/40 text-slate-300">
                  {investigationData.recent_flows.length === 0 ? (
                    <tr>
                      <td colSpan={6} className="py-4 text-center text-slate-500">No active flows observed for this host.</td>
                    </tr>
                  ) : (
                    investigationData.recent_flows.map((flow, i) => (
                      <tr key={i} className="hover:bg-slate-800/30">
                        <td className="py-2 px-3 font-semibold text-cyan-300">{flow.protocol}</td>
                        <td className="py-2 px-3 text-slate-300">{flow.source_ip}</td>
                        <td className="py-2 px-3 text-slate-300">{flow.destination_ip}</td>
                        <td className="py-2 px-3 text-slate-400">{flow.destination_port || '-'}</td>
                        <td className="py-2 px-3 text-slate-300">{flow.packet_count}</td>
                        <td className="py-2 px-3 text-right text-slate-400">{flow.total_bytes} B</td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </div>

        </div>
      )}

    </div>
  );
};
