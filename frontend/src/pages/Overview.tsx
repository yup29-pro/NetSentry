import React from 'react';
import { 
  ShieldAlert, 
  Activity, 
  Radio, 
  ArrowDownLeft, 
  ArrowUpRight, 
  Layers, 
  Zap,
  CheckCircle2
} from 'lucide-react';
import { 
  AreaChart, 
  Area, 
  XAxis, 
  YAxis, 
  CartesianGrid, 
  Tooltip, 
  ResponsiveContainer, 
  PieChart, 
  Pie, 
  Cell 
} from 'recharts';
import { SystemStats, ProtocolStat, TrafficHistoryPoint, SecurityAlert } from '../types';

interface OverviewProps {
  stats: SystemStats | null;
  protocols: ProtocolStat[];
  trafficHistory: TrafficHistoryPoint[];
  recentAlerts: SecurityAlert[];
  onInspectAlert: (alert: SecurityAlert) => void;
  onNavigateToTab: (tab: string) => void;
}

const PROTOCOL_COLORS: Record<string, string> = {
  TCP: '#06b6d4',
  UDP: '#3b82f6',
  DNS: '#8b5cf6',
  ICMP: '#f59e0b',
  OTHER: '#64748b',
};

const SEVERITY_BADGE: Record<string, string> = {
  CRITICAL: 'bg-rose-950/80 text-rose-300 border-rose-800',
  HIGH: 'bg-amber-950/80 text-amber-300 border-amber-800',
  MEDIUM: 'bg-blue-950/80 text-blue-300 border-blue-800',
  LOW: 'bg-slate-800 text-slate-300 border-slate-700',
  INFO: 'bg-cyan-950/80 text-cyan-300 border-cyan-800',
};

export const Overview: React.FC<OverviewProps> = ({
  stats,
  protocols,
  trafficHistory,
  recentAlerts,
  onInspectAlert,
  onNavigateToTab
}) => {
  return (
    <div className="space-y-6">
      
      {/* Top Banner / Status Overview */}
      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
        
        {/* Total Packets */}
        <div className="bg-slate-900/60 border border-slate-800 rounded-lg p-4 relative overflow-hidden">
          <div className="flex justify-between items-start">
            <div>
              <p className="text-xs font-mono text-slate-400 uppercase tracking-wider">Packets Inspected</p>
              <h3 className="text-2xl font-bold font-mono text-slate-100 mt-1">
                {(stats?.total_packets || 0).toLocaleString()}
              </h3>
              <div className="flex items-center space-x-2 mt-2 text-xs font-mono text-slate-400">
                <span className="flex items-center text-emerald-400">
                  <ArrowDownLeft className="w-3.5 h-3.5 mr-0.5" /> {(stats?.incoming_packets || 0).toLocaleString()} in
                </span>
                <span>•</span>
                <span className="flex items-center text-cyan-400">
                  <ArrowUpRight className="w-3.5 h-3.5 mr-0.5" /> {(stats?.outgoing_packets || 0).toLocaleString()} out
                </span>
              </div>
            </div>
            <div className="p-2.5 rounded-lg bg-cyan-500/10 border border-cyan-500/20 text-cyan-400">
              <Activity className="w-5 h-5" />
            </div>
          </div>
          <div className="absolute bottom-0 left-0 right-0 h-0.5 bg-cyan-500/40" />
        </div>

        {/* Network Throughput */}
        <div className="bg-slate-900/60 border border-slate-800 rounded-lg p-4 relative overflow-hidden">
          <div className="flex justify-between items-start">
            <div>
              <p className="text-xs font-mono text-slate-400 uppercase tracking-wider">Traffic Velocity</p>
              <h3 className="text-2xl font-bold font-mono text-slate-100 mt-1">
                {(stats?.packets_per_second || 0).toFixed(1)} <span className="text-xs font-normal text-slate-400">pkt/s</span>
              </h3>
              <p className="text-xs font-mono text-slate-400 mt-2">
                Bandwidth: <span className="text-slate-200">{((stats?.bytes_per_second || 0) / 1024).toFixed(1)} KB/s</span>
              </p>
            </div>
            <div className="p-2.5 rounded-lg bg-indigo-500/10 border border-indigo-500/20 text-indigo-400">
              <Zap className="w-5 h-5" />
            </div>
          </div>
          <div className="absolute bottom-0 left-0 right-0 h-0.5 bg-indigo-500/40" />
        </div>

        {/* Active Flows */}
        <div className="bg-slate-900/60 border border-slate-800 rounded-lg p-4 relative overflow-hidden">
          <div className="flex justify-between items-start">
            <div>
              <p className="text-xs font-mono text-slate-400 uppercase tracking-wider">Active Connections</p>
              <h3 className="text-2xl font-bold font-mono text-slate-100 mt-1">
                {(stats?.active_flows || 0).toLocaleString()}
              </h3>
              <p className="text-xs font-mono text-slate-400 mt-2">
                Interface: <span className="text-cyan-400 truncate">{stats?.active_interface || 'Auto'}</span>
              </p>
            </div>
            <div className="p-2.5 rounded-lg bg-blue-500/10 border border-blue-500/20 text-blue-400">
              <Layers className="w-5 h-5" />
            </div>
          </div>
          <div className="absolute bottom-0 left-0 right-0 h-0.5 bg-blue-500/40" />
        </div>

        {/* Security Alerts */}
        <div className="bg-slate-900/60 border border-slate-800 rounded-lg p-4 relative overflow-hidden">
          <div className="flex justify-between items-start">
            <div>
              <p className="text-xs font-mono text-slate-400 uppercase tracking-wider">Security Threats</p>
              <h3 className="text-2xl font-bold font-mono text-slate-100 mt-1">
                {stats?.total_alerts || 0}
              </h3>
              <div className="flex items-center space-x-2 mt-2 text-xs font-mono">
                <span className="text-rose-400 font-semibold">{stats?.critical_alerts || 0} Critical</span>
                <span>•</span>
                <span className="text-amber-400 font-semibold">{stats?.high_alerts || 0} High</span>
              </div>
            </div>
            <div className="p-2.5 rounded-lg bg-rose-500/10 border border-rose-500/20 text-rose-400">
              <ShieldAlert className="w-5 h-5" />
            </div>
          </div>
          <div className="absolute bottom-0 left-0 right-0 h-0.5 bg-rose-500/40" />
        </div>

      </div>

      {/* Traffic Charts & Protocol Breakdown */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        
        {/* Traffic Velocity Over Time */}
        <div className="lg:col-span-2 bg-slate-900/60 border border-slate-800 rounded-lg p-5">
          <div className="flex items-center justify-between mb-4">
            <div>
              <h4 className="text-sm font-semibold tracking-wide text-slate-200">Network Traffic Velocity (Bytes/sec)</h4>
              <p className="text-xs text-slate-400 font-mono">Real-time incoming vs outgoing network throughput</p>
            </div>
            <span className="text-[11px] font-mono bg-slate-800 border border-slate-700 text-slate-300 px-2 py-0.5 rounded">
              Sliding Window (2m)
            </span>
          </div>

          <div className="h-64 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={trafficHistory} margin={{ top: 10, right: 10, left: -20, bottom: 0 }}>
                <defs>
                  <linearGradient id="inboundGrad" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#10b981" stopOpacity={0.4}/>
                    <stop offset="95%" stopColor="#10b981" stopOpacity={0}/>
                  </linearGradient>
                  <linearGradient id="outboundGrad" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#06b6d4" stopOpacity={0.4}/>
                    <stop offset="95%" stopColor="#06b6d4" stopOpacity={0}/>
                  </linearGradient>
                </defs>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                <XAxis dataKey="timestamp" stroke="#64748b" tick={{ fontSize: 11 }} />
                <YAxis stroke="#64748b" tick={{ fontSize: 11 }} />
                <Tooltip 
                  contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155', borderRadius: '6px' }}
                  labelStyle={{ color: '#cbd5e1', fontFamily: 'monospace', fontSize: '11px' }}
                />
                <Area type="monotone" dataKey="incoming_bytes" name="Incoming (Bytes)" stroke="#10b981" fillOpacity={1} fill="url(#inboundGrad)" />
                <Area type="monotone" dataKey="outgoing_bytes" name="Outgoing (Bytes)" stroke="#06b6d4" fillOpacity={1} fill="url(#outboundGrad)" />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </div>

        {/* Protocol Distribution */}
        <div className="bg-slate-900/60 border border-slate-800 rounded-lg p-5 flex flex-col justify-between">
          <div>
            <h4 className="text-sm font-semibold tracking-wide text-slate-200 mb-1">Protocol Distribution</h4>
            <p className="text-xs text-slate-400 font-mono mb-4">L4 and application protocol inspection</p>
            
            <div className="h-44 w-full flex items-center justify-center">
              {protocols.length > 0 ? (
                <ResponsiveContainer width="100%" height="100%">
                  <PieChart>
                    <Pie
                      data={protocols}
                      dataKey="count"
                      nameKey="protocol"
                      cx="50%"
                      cy="50%"
                      innerRadius={42}
                      outerRadius={65}
                      paddingAngle={4}
                    >
                      {protocols.map((entry) => (
                        <Cell key={`cell-${entry.protocol}`} fill={PROTOCOL_COLORS[entry.protocol] || '#64748b'} />
                      ))}
                    </Pie>
                    <Tooltip 
                      contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155', borderRadius: '6px' }}
                      itemStyle={{ color: '#f1f5f9', fontSize: '12px' }}
                    />
                  </PieChart>
                </ResponsiveContainer>
              ) : (
                <div className="text-xs font-mono text-slate-500">Awaiting traffic capture...</div>
              )}
            </div>
          </div>

          <div className="space-y-2 mt-4 pt-3 border-t border-slate-800">
            {protocols.map((p) => (
              <div key={p.protocol} className="flex items-center justify-between text-xs font-mono">
                <div className="flex items-center space-x-2">
                  <span className="w-2.5 h-2.5 rounded-full" style={{ backgroundColor: PROTOCOL_COLORS[p.protocol] || '#64748b' }} />
                  <span className="text-slate-300 font-semibold">{p.protocol}</span>
                </div>
                <div className="flex items-center space-x-3 text-slate-400">
                  <span>{p.count.toLocaleString()} pkts</span>
                  <span className="text-slate-200 font-medium w-10 text-right">{p.percentage}%</span>
                </div>
              </div>
            ))}
          </div>

        </div>

      </div>

      {/* Latest Security Threat Detections */}
      <div className="bg-slate-900/60 border border-slate-800 rounded-lg p-5">
        <div className="flex items-center justify-between mb-4">
          <div className="flex items-center space-x-2">
            <ShieldAlert className="w-4 h-4 text-rose-400" />
            <h4 className="text-sm font-semibold tracking-wide text-slate-200">Recent Security Alerts</h4>
          </div>
          <button 
            onClick={() => onNavigateToTab('threats')}
            className="text-xs font-mono text-cyan-400 hover:text-cyan-300 transition-colors"
          >
            View All Detections &rarr;
          </button>
        </div>

        {recentAlerts.length === 0 ? (
          <div className="py-8 text-center text-xs font-mono text-slate-500 flex flex-col items-center justify-center">
            <CheckCircle2 className="w-6 h-6 text-emerald-500/60 mb-2" />
            No threats detected in the current monitoring window.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs font-mono">
              <thead className="bg-slate-950/60 text-slate-400 border-b border-slate-800">
                <tr>
                  <th className="py-2.5 px-3">Timestamp</th>
                  <th className="py-2.5 px-3">Severity</th>
                  <th className="py-2.5 px-3">Category</th>
                  <th className="py-2.5 px-3">Source IP</th>
                  <th className="py-2.5 px-3">Description</th>
                  <th className="py-2.5 px-3 text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60 text-slate-300">
                {recentAlerts.slice(0, 5).map((alert) => (
                  <tr key={alert.id} className="hover:bg-slate-800/40 transition-colors">
                    <td className="py-2.5 px-3 text-slate-400 whitespace-nowrap">
                      {new Date(alert.timestamp).toLocaleTimeString()}
                    </td>
                    <td className="py-2.5 px-3">
                      <span className={`px-2 py-0.5 rounded text-[10px] font-bold border ${SEVERITY_BADGE[alert.severity] || SEVERITY_BADGE.INFO}`}>
                        {alert.severity}
                      </span>
                    </td>
                    <td className="py-2.5 px-3 text-cyan-300 font-medium whitespace-nowrap">{alert.category}</td>
                    <td className="py-2.5 px-3 text-slate-200 font-bold whitespace-nowrap">{alert.source_ip}</td>
                    <td className="py-2.5 px-3 text-slate-300 max-w-md truncate">{alert.description}</td>
                    <td className="py-2.5 px-3 text-right whitespace-nowrap">
                      <button
                        onClick={() => onInspectAlert(alert)}
                        className="px-2.5 py-1 rounded bg-slate-800 hover:bg-slate-700 text-slate-300 hover:text-white border border-slate-700 text-[11px] transition-colors"
                      >
                        Inspect
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

    </div>
  );
};
