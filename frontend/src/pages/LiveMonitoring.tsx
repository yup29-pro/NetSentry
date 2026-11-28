import React, { useState } from 'react';
import { 
  Pause, 
  Play, 
  Search, 
  Filter, 
  ArrowDownLeft, 
  ArrowUpRight, 
  Radio, 
  Database
} from 'lucide-react';
import { NetworkPacket } from '../types';

interface LiveMonitoringProps {
  packets: NetworkPacket[];
  isPaused: boolean;
  onTogglePause: () => void;
  onSelectIpForInvestigation: (ip: string) => void;
}

export const LiveMonitoring: React.FC<LiveMonitoringProps> = ({
  packets,
  isPaused,
  onTogglePause,
  onSelectIpForInvestigation,
}) => {
  const [searchTerm, setSearchTerm] = useState('');
  const [selectedProtocol, setSelectedProtocol] = useState<string>('ALL');
  const [selectedDirection, setSelectedDirection] = useState<string>('ALL');

  const filteredPackets = packets.filter((pkt) => {
    // Protocol filter
    if (selectedProtocol !== 'ALL' && pkt.protocol !== selectedProtocol) return false;
    // Direction filter
    if (selectedDirection !== 'ALL' && pkt.direction !== selectedDirection) return false;
    // Search query
    if (searchTerm) {
      const q = searchTerm.toLowerCase();
      const matchSrc = pkt.source_ip.toLowerCase().includes(q);
      const matchDst = pkt.destination_ip.toLowerCase().includes(q);
      const matchPort = (pkt.source_port?.toString() || '').includes(q) || (pkt.destination_port?.toString() || '').includes(q);
      if (!matchSrc && !matchDst && !matchPort) return false;
    }
    return true;
  });

  return (
    <div className="space-y-4">
      
      {/* Control Bar */}
      <div className="bg-slate-900/60 border border-slate-800 rounded-lg p-3 flex flex-wrap items-center justify-between gap-3">
        
        {/* Search */}
        <div className="relative flex-1 min-w-[240px]">
          <Search className="w-4 h-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
          <input
            type="text"
            placeholder="Filter by IP (e.g. 192.168.1.1) or Port (e.g. 443)..."
            value={searchTerm}
            onChange={(e) => setSearchTerm(e.target.value)}
            className="w-full bg-slate-950/70 border border-slate-800 rounded pl-9 pr-3 py-1.5 text-xs font-mono text-slate-200 placeholder-slate-500 focus:outline-none focus:border-cyan-500/50"
          />
        </div>

        {/* Filters */}
        <div className="flex items-center space-x-2">
          
          {/* Protocol dropdown */}
          <div className="flex items-center space-x-1.5 bg-slate-950/70 border border-slate-800 px-2 py-1 rounded">
            <Filter className="w-3.5 h-3.5 text-slate-400" />
            <select
              value={selectedProtocol}
              onChange={(e) => setSelectedProtocol(e.target.value)}
              className="bg-transparent text-xs font-mono text-slate-300 focus:outline-none"
            >
              <option value="ALL">All Protocols</option>
              <option value="TCP">TCP</option>
              <option value="UDP">UDP</option>
              <option value="DNS">DNS</option>
              <option value="ICMP">ICMP</option>
              <option value="OTHER">Other</option>
            </select>
          </div>

          {/* Direction dropdown */}
          <div className="bg-slate-950/70 border border-slate-800 px-2 py-1 rounded">
            <select
              value={selectedDirection}
              onChange={(e) => setSelectedDirection(e.target.value)}
              className="bg-transparent text-xs font-mono text-slate-300 focus:outline-none"
            >
              <option value="ALL">All Directions</option>
              <option value="INBOUND">Inbound</option>
              <option value="OUTBOUND">Outbound</option>
              <option value="LOCAL">Local</option>
            </select>
          </div>

          {/* Pause / Resume Stream */}
          <button
            onClick={onTogglePause}
            className={`flex items-center space-x-1.5 px-3 py-1 rounded text-xs font-mono font-medium border transition-colors ${
              isPaused
                ? 'bg-amber-600/20 text-amber-300 border-amber-500/40 hover:bg-amber-600/30'
                : 'bg-slate-800 text-slate-300 border-slate-700 hover:bg-slate-700'
            }`}
          >
            {isPaused ? <Play className="w-3.5 h-3.5" /> : <Pause className="w-3.5 h-3.5" />}
            <span>{isPaused ? 'Resume Stream' : 'Pause Stream'}</span>
          </button>

        </div>

      </div>

      {/* Packet Stream Table */}
      <div className="bg-slate-900/60 border border-slate-800 rounded-lg overflow-hidden">
        <div className="px-4 py-2.5 bg-slate-950/40 border-b border-slate-800 flex items-center justify-between">
          <div className="flex items-center space-x-2">
            <Radio className="w-4 h-4 text-cyan-400 animate-pulse" />
            <span className="text-xs font-semibold text-slate-200">Live Traffic Stream</span>
            <span className="text-[11px] font-mono text-slate-400">({filteredPackets.length} in buffer)</span>
          </div>
          {isPaused && (
            <span className="text-[11px] font-mono bg-amber-950 text-amber-300 border border-amber-800 px-2 py-0.5 rounded">
              Stream Paused
            </span>
          )}
        </div>

        <div className="overflow-x-auto max-h-[600px] overflow-y-auto">
          <table className="w-full text-left text-xs font-mono">
            <thead className="bg-slate-950/80 text-slate-400 border-b border-slate-800 sticky top-0 z-10">
              <tr>
                <th className="py-2.5 px-3">Timestamp</th>
                <th className="py-2.5 px-3">Direction</th>
                <th className="py-2.5 px-3">Protocol</th>
                <th className="py-2.5 px-3">Source IP</th>
                <th className="py-2.5 px-3">Src Port</th>
                <th className="py-2.5 px-3">Destination IP</th>
                <th className="py-2.5 px-3">Dst Port</th>
                <th className="py-2.5 px-3">Flags</th>
                <th className="py-2.5 px-3 text-right">Length</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/40 text-slate-300">
              {filteredPackets.length === 0 ? (
                <tr>
                  <td colSpan={9} className="py-12 text-center text-slate-500">
                    No matching packets in stream. Ensure capture is started.
                  </td>
                </tr>
              ) : (
                filteredPackets.map((pkt, idx) => (
                  <tr key={idx} className="hover:bg-slate-800/30 transition-colors">
                    <td className="py-2 px-3 text-slate-400 whitespace-nowrap">
                      {new Date(pkt.timestamp).toLocaleTimeString()}
                    </td>
                    <td className="py-2 px-3 whitespace-nowrap">
                      <span className={`inline-flex items-center px-1.5 py-0.5 rounded text-[10px] font-semibold ${
                        pkt.direction === 'INBOUND'
                          ? 'bg-emerald-950/80 text-emerald-300 border border-emerald-800'
                          : pkt.direction === 'OUTBOUND'
                          ? 'bg-cyan-950/80 text-cyan-300 border border-cyan-800'
                          : 'bg-slate-800 text-slate-400 border border-slate-700'
                      }`}>
                        {pkt.direction === 'INBOUND' ? <ArrowDownLeft className="w-3 h-3 mr-1" /> : <ArrowUpRight className="w-3 h-3 mr-1" />}
                        {pkt.direction}
                      </span>
                    </td>
                    <td className="py-2 px-3 whitespace-nowrap">
                      <span className="font-semibold text-slate-200">{pkt.protocol}</span>
                    </td>
                    <td className="py-2 px-3 whitespace-nowrap">
                      <button 
                        onClick={() => onSelectIpForInvestigation(pkt.source_ip)}
                        className="text-cyan-400 hover:underline hover:text-cyan-300 font-bold"
                        title="Investigate this IP"
                      >
                        {pkt.source_ip}
                      </button>
                    </td>
                    <td className="py-2 px-3 text-slate-400">{pkt.source_port || '-'}</td>
                    <td className="py-2 px-3 whitespace-nowrap">
                      <button 
                        onClick={() => onSelectIpForInvestigation(pkt.destination_ip)}
                        className="text-slate-300 hover:underline hover:text-cyan-300 font-medium"
                        title="Investigate this IP"
                      >
                        {pkt.destination_ip}
                      </button>
                    </td>
                    <td className="py-2 px-3 text-slate-400">{pkt.destination_port || '-'}</td>
                    <td className="py-2 px-3 text-slate-400 font-mono text-[11px]">{pkt.tcp_flags || '-'}</td>
                    <td className="py-2 px-3 text-right text-slate-400 font-mono">{pkt.packet_size} B</td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

    </div>
  );
};
