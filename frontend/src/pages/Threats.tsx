import React, { useState } from 'react';
import { 
  ShieldAlert, 
  Filter, 
  CheckCircle, 
  AlertTriangle, 
  Info, 
  Search, 
  ExternalLink 
} from 'lucide-react';
import { SecurityAlert } from '../types';

interface ThreatsProps {
  alerts: SecurityAlert[];
  onUpdateAlertStatus: (alertId: number, status: string) => void;
  onSelectIpForInvestigation: (ip: string) => void;
}

const SEVERITY_BADGE: Record<string, string> = {
  CRITICAL: 'bg-rose-950 text-rose-300 border-rose-800',
  HIGH: 'bg-amber-950 text-amber-300 border-amber-800',
  MEDIUM: 'bg-blue-950 text-blue-300 border-blue-800',
  LOW: 'bg-slate-800 text-slate-300 border-slate-700',
  INFO: 'bg-cyan-950 text-cyan-300 border-cyan-800',
};

export const Threats: React.FC<ThreatsProps> = ({
  alerts,
  onUpdateAlertStatus,
  onSelectIpForInvestigation,
}) => {
  const [selectedSeverity, setSelectedSeverity] = useState('ALL');
  const [selectedCategory, setSelectedCategory] = useState('ALL');
  const [selectedStatus, setSelectedStatus] = useState('ALL');
  const [inspectingAlert, setInspectingAlert] = useState<SecurityAlert | null>(null);

  const filteredAlerts = alerts.filter((alert) => {
    if (selectedSeverity !== 'ALL' && alert.severity !== selectedSeverity) return false;
    if (selectedCategory !== 'ALL' && alert.category !== selectedCategory) return false;
    if (selectedStatus !== 'ALL' && alert.status !== selectedStatus) return false;
    return true;
  });

  return (
    <div className="space-y-4">
      
      {/* Filter Header */}
      <div className="bg-slate-900/60 border border-slate-800 rounded-lg p-3 flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center space-x-2">
          <ShieldAlert className="w-5 h-5 text-rose-400" />
          <h3 className="text-sm font-semibold text-slate-200">Threat Detections & Alerts</h3>
          <span className="text-xs font-mono text-slate-400">({filteredAlerts.length} total)</span>
        </div>

        <div className="flex items-center space-x-2">
          {/* Severity */}
          <select
            value={selectedSeverity}
            onChange={(e) => setSelectedSeverity(e.target.value)}
            className="bg-slate-950/70 border border-slate-800 text-slate-300 rounded px-2 py-1 text-xs font-mono focus:outline-none"
          >
            <option value="ALL">All Severities</option>
            <option value="CRITICAL">Critical</option>
            <option value="HIGH">High</option>
            <option value="MEDIUM">Medium</option>
            <option value="LOW">Low</option>
          </select>

          {/* Category */}
          <select
            value={selectedCategory}
            onChange={(e) => setSelectedCategory(e.target.value)}
            className="bg-slate-950/70 border border-slate-800 text-slate-300 rounded px-2 py-1 text-xs font-mono focus:outline-none"
          >
            <option value="ALL">All Categories</option>
            <option value="Port Scan">Port Scan</option>
            <option value="SYN Flood">SYN Flood</option>
            <option value="Suspicious IP">Suspicious IP</option>
            <option value="Traffic Anomaly">Traffic Anomaly</option>
            <option value="DNS Anomaly">DNS Anomaly</option>
          </select>

          {/* Status */}
          <select
            value={selectedStatus}
            onChange={(e) => setSelectedStatus(e.target.value)}
            className="bg-slate-950/70 border border-slate-800 text-slate-300 rounded px-2 py-1 text-xs font-mono focus:outline-none"
          >
            <option value="ALL">All Statuses</option>
            <option value="NEW">New</option>
            <option value="ACKNOWLEDGED">Acknowledged</option>
            <option value="RESOLVED">Resolved</option>
          </select>
        </div>
      </div>

      {/* Main Table + Side Inspector Layout */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
        
        {/* Alerts List */}
        <div className={`space-y-3 ${inspectingAlert ? 'lg:col-span-2' : 'lg:col-span-3'}`}>
          {filteredAlerts.length === 0 ? (
            <div className="bg-slate-900/60 border border-slate-800 rounded-lg p-12 text-center text-xs font-mono text-slate-500">
              No security threat detections matching criteria.
            </div>
          ) : (
            filteredAlerts.map((alert) => (
              <div 
                key={alert.id}
                onClick={() => setInspectingAlert(alert)}
                className={`bg-slate-900/60 border rounded-lg p-4 cursor-pointer transition-all hover:bg-slate-800/40 ${
                  inspectingAlert?.id === alert.id ? 'border-cyan-500/50 bg-slate-800/50 shadow-md' : 'border-slate-800'
                }`}
              >
                <div className="flex items-start justify-between">
                  <div className="flex items-center space-x-2.5">
                    <span className={`px-2 py-0.5 rounded text-[10px] font-bold border ${SEVERITY_BADGE[alert.severity]}`}>
                      {alert.severity}
                    </span>
                    <span className="text-xs font-semibold text-slate-200">{alert.category}</span>
                    <span className="text-xs font-mono text-slate-400">•</span>
                    <span className="text-xs font-mono text-slate-400">{new Date(alert.timestamp).toLocaleString()}</span>
                  </div>

                  <div className="flex items-center space-x-2">
                    <span className={`text-[10px] font-mono px-2 py-0.5 rounded ${
                      alert.status === 'NEW' ? 'bg-rose-950/70 text-rose-300' :
                      alert.status === 'ACKNOWLEDGED' ? 'bg-amber-950/70 text-amber-300' : 'bg-emerald-950/70 text-emerald-300'
                    }`}>
                      {alert.status}
                    </span>
                  </div>
                </div>

                <p className="text-xs text-slate-300 mt-2 font-mono">{alert.description}</p>

                <div className="flex items-center justify-between mt-3 pt-2.5 border-t border-slate-800/60 text-xs font-mono">
                  <div className="flex items-center space-x-4">
                    <span>
                      Src: <button 
                        onClick={(e) => { e.stopPropagation(); onSelectIpForInvestigation(alert.source_ip); }}
                        className="text-cyan-400 font-bold hover:underline"
                      >{alert.source_ip}</button>
                    </span>
                    {alert.destination_ip && (
                      <span>Dst: <span className="text-slate-300">{alert.destination_ip}</span></span>
                    )}
                  </div>
                  <span className="text-slate-500 text-[11px]">{alert.detection_rule}</span>
                </div>
              </div>
            ))
          )}
        </div>

        {/* Detailed Inspector Pane */}
        {inspectingAlert && (
          <div className="bg-slate-900/80 border border-cyan-500/30 rounded-lg p-5 space-y-4 self-start sticky top-20">
            <div className="flex items-center justify-between border-b border-slate-800 pb-3">
              <div>
                <h4 className="text-sm font-bold text-slate-100">Threat Investigation Details</h4>
                <p className="text-xs font-mono text-slate-400">Alert #{inspectingAlert.id}</p>
              </div>
              <button 
                onClick={() => setInspectingAlert(null)}
                className="text-slate-400 hover:text-white text-xs font-mono"
              >
                ✕ Close
              </button>
            </div>

            <div className="space-y-3 text-xs font-mono">
              <div>
                <span className="text-slate-400 block mb-1">Detection Category:</span>
                <span className="text-cyan-300 font-semibold">{inspectingAlert.category}</span>
              </div>

              <div>
                <span className="text-slate-400 block mb-1">Detection Rule:</span>
                <span className="text-slate-300">{inspectingAlert.detection_rule}</span>
              </div>

              <div>
                <span className="text-slate-400 block mb-1">Source Target:</span>
                <div className="flex items-center justify-between bg-slate-950 p-2 rounded border border-slate-800">
                  <span className="font-bold text-cyan-400">{inspectingAlert.source_ip}</span>
                  <button 
                    onClick={() => onSelectIpForInvestigation(inspectingAlert.source_ip)}
                    className="text-[11px] text-cyan-400 hover:underline flex items-center"
                  >
                    Investigate IP <ExternalLink className="w-3 h-3 ml-1" />
                  </button>
                </div>
              </div>

              <div>
                <span className="text-slate-400 block mb-1">Supporting Forensic Evidence:</span>
                <pre className="bg-slate-950 p-3 rounded border border-slate-800 text-[11px] text-emerald-400 overflow-x-auto">
                  {JSON.stringify(inspectingAlert.evidence || {}, null, 2)}
                </pre>
              </div>

              <div className="pt-3 border-t border-slate-800 flex items-center space-x-2">
                <button
                  onClick={() => onUpdateAlertStatus(inspectingAlert.id, 'ACKNOWLEDGED')}
                  className="flex-1 py-1.5 rounded bg-amber-600/20 text-amber-300 border border-amber-600/40 hover:bg-amber-600/30 font-medium"
                >
                  Acknowledge
                </button>
                <button
                  onClick={() => onUpdateAlertStatus(inspectingAlert.id, 'RESOLVED')}
                  className="flex-1 py-1.5 rounded bg-emerald-600/20 text-emerald-300 border border-emerald-600/40 hover:bg-emerald-600/30 font-medium"
                >
                  Resolve
                </button>
              </div>
            </div>
          </div>
        )}

      </div>

    </div>
  );
};
